// Package notify:
//
//	cfg.ResetNotifier = notify.FromEnv()
//	cfg.ResetNotifier = notify.NewMulti(notify.NewSMTP(notify.SMTPConfig{Host: "smtp.example.com", Port: 587, From: "no-reply@example.com"}), myNotifier)
package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	authapi "github.com/SORNISITH/auth-api"
)

var (
	_ authapi.PasswordResetNotifier = (*SMTP)(nil)
	_ authapi.PasswordResetNotifier = (*Telegram)(nil)
	_ authapi.PasswordResetNotifier = (*Twilio)(nil)
	_ authapi.PasswordResetNotifier = (*Multi)(nil)
)

// ResetText [Public]: formats the same reset link and optional code for any channel.
func ResetText(msg authapi.PasswordResetMessage) string {
	var text strings.Builder
	text.WriteString("Reset your password\n\n")
	if msg.Link != "" {
		text.WriteString("Open this link:\n")
		text.WriteString(msg.Link)
		text.WriteString("\n\n")
	}
	if msg.Code != "" {
		text.WriteString("Or enter this code: ")
		text.WriteString(msg.Code)
		text.WriteString("\n\n")
	}
	fmt.Fprintf(&text, "This expires %s.\n", msg.ExpiresAt.UTC().Format(time.RFC1123))
	text.WriteString("If you did not request this, ignore this message.\n")
	return text.String()
}

// SMTPConfig [Public]: SMTP server settings.
type SMTPConfig struct {
	Host        string
	Port        int
	Username    string
	Password    string
	From        string
	ImplicitTLS bool
	// Timeout: 15 * time.Second (default)
	Timeout time.Duration
}

// SMTP [Public]: sends reset messages by email.
type SMTP struct {
	Config SMTPConfig
}

// NewSMTP [Public]: creates an SMTP sender with default port 587.
func NewSMTP(config SMTPConfig) *SMTP {
	if config.Port == 0 {
		config.Port = 587
	}
	return &SMTP{Config: config}
}

// Configured [Public]: reports whether enough settings are present to send mail.
func (s *SMTP) Configured() bool {
	return s != nil && headerSafe(s.Config.Host) != "" && headerSafe(s.Config.From) != ""
}

// SendPasswordReset [Public]: sends the reset link and code to the account email.
func (s *SMTP) SendPasswordReset(ctx context.Context, msg authapi.PasswordResetMessage) error {
	return s.send(ctx, msg.Email, "Reset your password", ResetText(msg))
}

// SendEmailConfirm [Public]: sends the confirm link to the new email.
func (s *SMTP) SendEmailConfirm(ctx context.Context, msg authapi.EmailConfirmMessage) error {
	return s.send(ctx, msg.Email, "Confirm your email", ConfirmText(msg))
}

// ConfirmText [Public]: returns the text of a confirm message.
func ConfirmText(msg authapi.EmailConfirmMessage) string {
	text := "Open this link and type your password to finish your sign-up:\n"
	if msg.Change {
		text = "Open this link in the browser where you are signed in, to use this email for your account:\n"
	}
	return text + msg.Link + "\n\nThis expires " + msg.ExpiresAt.UTC().Format(time.RFC1123) + ".\nIf you did not request this, ignore this message.\n"
}

// send [Private]: sends one text email.
func (s *SMTP) send(ctx context.Context, email, subject, text string) error {
	if !s.Configured() {
		return errors.New("notify: SMTP_HOST and SMTP_FROM are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	to := headerSafe(email)
	if to == "" {
		return errors.New("notify: recipient email is empty")
	}
	host := headerSafe(s.Config.Host)
	from := headerSafe(s.Config.From)
	fromHeader := from
	if parsed, err := mail.ParseAddress(from); err == nil {
		from, fromHeader = parsed.Address, parsed.String()
	}
	var auth smtp.Auth
	if s.Config.Username != "" {
		auth = smtp.PlainAuth("", s.Config.Username, s.Config.Password, host)
	}
	headers := []string{
		"From: " + fromHeader,
		"To: " + to,
		"Subject: " + subject,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"Date: " + time.Now().Format(time.RFC1123Z),
	}
	message := []byte(strings.Join(headers, "\r\n") + "\r\n\r\n" + text)
	address := net.JoinHostPort(host, strconv.Itoa(s.Config.Port))
	timeout := s.Config.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if s.Config.ImplicitTLS || s.Config.Port == 465 {
		return sendImplicitTLS(ctx, address, host, auth, from, to, message, timeout)
	}
	return sendSTARTTLS(ctx, address, host, auth, from, to, message, timeout)
}

// sendSTARTTLS [Private]: sends mail over STARTTLS.
func sendSTARTTLS(ctx context.Context, address, host string, auth smtp.Auth, from, to string, message []byte, timeout time.Duration) error {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("notify: connect SMTP: %w", err)
	}
	defer conn.Close()
	setDeadline(conn, ctx, timeout)
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("notify: start SMTP client: %w", err)
	}
	secure := false
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("notify: STARTTLS: %w", err)
		}
		secure = true
	}
	if auth != nil && !secure {
		return errors.New("notify: SMTP server does not offer STARTTLS; refusing to send credentials in clear text")
	}
	return smtpDeliver(client, auth, from, to, message)
}

// sendImplicitTLS [Private]: sends mail over a TLS connection.
func sendImplicitTLS(ctx context.Context, address, host string, auth smtp.Auth, from, to string, message []byte, timeout time.Duration) error {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", address, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return fmt.Errorf("notify: connect SMTP over TLS: %w", err)
	}
	defer conn.Close()
	setDeadline(conn, ctx, timeout)
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("notify: start SMTP client: %w", err)
	}
	return smtpDeliver(client, auth, from, to, message)
}

// setDeadline [Private]: limits the time of the connection.
func setDeadline(conn net.Conn, ctx context.Context, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
}

// smtpDeliver [Private]: logs in and sends one message.
func smtpDeliver(client *smtp.Client, auth smtp.Auth, from, to string, message []byte) error {
	defer client.Close()
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("notify: SMTP auth: %w", err)
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(message); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}

// TelegramConfig [Public]: Telegram bot settings.
type TelegramConfig struct {
	BotToken string
	ChatID   string
	APIBase  string
	Client   *http.Client
}

// Telegram [Public]: delivers reset messages to a Telegram chat ID.
type Telegram struct {
	Config TelegramConfig
	client *http.Client
}

// NewTelegram [Public]: creates a Telegram sender.
func NewTelegram(config TelegramConfig) *Telegram {
	if strings.TrimSpace(config.APIBase) == "" {
		config.APIBase = "https://api.telegram.org"
	}
	client := config.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &Telegram{Config: config, client: client}
}

// Configured [Public]: reports whether a bot token is available.
func (t *Telegram) Configured() bool {
	return t != nil && strings.TrimSpace(t.Config.BotToken) != ""
}

// SendMessage [Public]: sends text to one Telegram chat.
func (t *Telegram) SendMessage(ctx context.Context, chatID, text string) error {
	if !t.Configured() {
		return errors.New("notify: Telegram bot token is required")
	}
	if strings.TrimSpace(chatID) == "" {
		return errors.New("notify: Telegram chat ID is empty")
	}
	endpoint := strings.TrimRight(t.Config.APIBase, "/") + "/bot" + t.Config.BotToken + "/sendMessage"
	form := url.Values{
		"chat_id":                  {chatID},
		"text":                     {text},
		"disable_web_page_preview": {"true"},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := t.client.Do(request)
	if err != nil {
		// Removes the bot token from the error.
		return errors.New(strings.ReplaceAll(err.Error(), t.Config.BotToken, "[redacted]"))
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("notify: Telegram returned %s: %s", response.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

// SendReset [Public]: sends a formatted reset message to one Telegram chat.
func (t *Telegram) SendReset(ctx context.Context, chatID string, msg authapi.PasswordResetMessage) error {
	return t.SendMessage(ctx, chatID, ResetText(msg))
}

// SendPasswordReset [Public]: sends the reset link and code to Config.ChatID.
func (t *Telegram) SendPasswordReset(ctx context.Context, msg authapi.PasswordResetMessage) error {
	return t.SendReset(ctx, t.Config.ChatID, msg)
}

// TwilioConfig [Public]: Twilio SMS settings.
type TwilioConfig struct {
	AccountSID string
	AuthToken  string
	From       string
	To         string
	APIBase    string
	Client     *http.Client
}

// Twilio [Public]: delivers reset messages by SMS.
type Twilio struct {
	Config TwilioConfig
	client *http.Client
}

// NewTwilio [Public]: creates a Twilio SMS sender.
func NewTwilio(config TwilioConfig) *Twilio {
	if strings.TrimSpace(config.APIBase) == "" {
		config.APIBase = "https://api.twilio.com"
	}
	client := config.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &Twilio{Config: config, client: client}
}

// Configured [Public]: reports whether Twilio credentials and a sender are present.
func (t *Twilio) Configured() bool {
	return t != nil &&
		strings.TrimSpace(t.Config.AccountSID) != "" &&
		strings.TrimSpace(t.Config.AuthToken) != "" &&
		strings.TrimSpace(t.Config.From) != ""
}

// SendSMS [Public]: sends text to one phone number through Twilio.
func (t *Twilio) SendSMS(ctx context.Context, to, text string) error {
	if !t.Configured() {
		return errors.New("notify: Twilio AccountSID, AuthToken, and From are required")
	}
	if strings.TrimSpace(to) == "" {
		return errors.New("notify: SMS recipient is empty")
	}
	endpoint := strings.TrimRight(t.Config.APIBase, "/") + "/2010-04-01/Accounts/" + url.PathEscape(t.Config.AccountSID) + "/Messages.json"
	form := url.Values{
		"To":   {to},
		"From": {t.Config.From},
		"Body": {text},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	request.SetBasicAuth(t.Config.AccountSID, t.Config.AuthToken)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := t.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("notify: Twilio returned %s: %s", response.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

// SendReset [Public]: sends a formatted reset message by SMS.
func (t *Twilio) SendReset(ctx context.Context, to string, msg authapi.PasswordResetMessage) error {
	return t.SendSMS(ctx, to, ResetText(msg))
}

// SendPasswordReset [Public]: sends the reset link and code to Config.To.
func (t *Twilio) SendPasswordReset(ctx context.Context, msg authapi.PasswordResetMessage) error {
	return t.SendReset(ctx, t.Config.To, msg)
}

// Multi [Public]: sends each reset message through every notifier.
type Multi struct {
	Notifiers []authapi.PasswordResetNotifier
}

// NewMulti [Public]: creates a notifier that uses all given notifiers.
func NewMulti(notifiers ...authapi.PasswordResetNotifier) *Multi {
	return &Multi{Notifiers: notifiers}
}

// SendPasswordReset [Public]: sends through every configured notifier and joins failures.
func (m *Multi) SendPasswordReset(ctx context.Context, msg authapi.PasswordResetMessage) error {
	if m == nil || len(m.Notifiers) == 0 {
		return errors.New("notify: no reset notifiers configured")
	}
	var errs []error
	sent, delivered := 0, 0
	for _, notifier := range m.Notifiers {
		if notifier == nil {
			continue
		}
		sent++
		if err := notifier.SendPasswordReset(ctx, msg); err != nil {
			errs = append(errs, err)
			continue
		}
		delivered++
	}
	if sent == 0 {
		return errors.New("notify: no reset notifiers configured")
	}
	if delivered > 0 {
		return nil
	}
	return errors.Join(errs...)
}

// headerSafe [Private]: removes line breaks from a mail header value.
func headerSafe(value string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(value))
}
