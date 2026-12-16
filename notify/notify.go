// Package notify contains optional password-reset delivery helpers for
// auth-api. SMTP works with your own mail server or a third-party SMTP relay;
// Telegram and Twilio send the same reset link/code by chat or SMS.
package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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

// ResetText formats the same reset link and optional code for any channel.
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

// SMTPConfig configures a standard SMTP submission server. Port 587 with
// STARTTLS is the default. Third-party relays usually work with the same
// fields, for example smtp.sendgrid.net / apikey / <api-key>.
type SMTPConfig struct {
	Host        string
	Port        int
	Username    string
	Password    string
	From        string
	ImplicitTLS bool
	// Timeout bounds dialing and the whole SMTP conversation. Defaults to 15s.
	Timeout time.Duration
}

// SMTP delivers reset messages through net/smtp.
type SMTP struct {
	Config SMTPConfig
}

// NewSMTP creates an SMTP sender with default port 587.
func NewSMTP(config SMTPConfig) *SMTP {
	if config.Port == 0 {
		config.Port = 587
	}
	return &SMTP{Config: config}
}

// Configured reports whether enough settings are present to send mail.
func (s *SMTP) Configured() bool {
	return s != nil && headerSafe(s.Config.Host) != "" && headerSafe(s.Config.From) != ""
}

// SendPasswordReset sends the reset link and code to the account email.
func (s *SMTP) SendPasswordReset(ctx context.Context, msg authapi.PasswordResetMessage) error {
	if !s.Configured() {
		return errors.New("notify: SMTP_HOST and SMTP_FROM are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	to := headerSafe(msg.Email)
	if to == "" {
		return errors.New("notify: reset recipient email is empty")
	}
	host := headerSafe(s.Config.Host)
	from := headerSafe(s.Config.From)
	var auth smtp.Auth
	if s.Config.Username != "" {
		auth = smtp.PlainAuth("", s.Config.Username, s.Config.Password, host)
	}
	headers := []string{
		"From: " + from,
		"To: " + to,
		"Subject: Reset your password",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"Date: " + time.Now().Format(time.RFC1123Z),
	}
	message := []byte(strings.Join(headers, "\r\n") + "\r\n\r\n" + ResetText(msg))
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

func setDeadline(conn net.Conn, ctx context.Context, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
}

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

// TelegramConfig configures the Telegram Bot API sender. ChatID is the default
// destination used when Telegram implements the reset notifier interface.
type TelegramConfig struct {
	BotToken string
	ChatID   string
	APIBase  string
	Client   *http.Client
}

// Telegram delivers reset messages to a Telegram chat ID.
type Telegram struct {
	Config TelegramConfig
	client *http.Client
}

// NewTelegram creates a Telegram sender.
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

// Configured reports whether a bot token is available.
func (t *Telegram) Configured() bool {
	return t != nil && strings.TrimSpace(t.Config.BotToken) != ""
}

// SendMessage sends arbitrary text to one Telegram chat.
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
		// Transport errors include the URL, which carries the bot token.
		return errors.New(strings.ReplaceAll(err.Error(), t.Config.BotToken, "[redacted]"))
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("notify: Telegram returned %s: %s", response.Status, strings.TrimSpace(string(body)))
	}
	return nil
}

// SendReset sends a formatted reset message to one Telegram chat.
func (t *Telegram) SendReset(ctx context.Context, chatID string, msg authapi.PasswordResetMessage) error {
	return t.SendMessage(ctx, chatID, ResetText(msg))
}

// SendPasswordReset sends the reset link and code to Config.ChatID.
func (t *Telegram) SendPasswordReset(ctx context.Context, msg authapi.PasswordResetMessage) error {
	return t.SendReset(ctx, t.Config.ChatID, msg)
}

// TwilioConfig configures the Twilio Messages API sender. To is the default
// destination used when Twilio implements the reset notifier interface.
type TwilioConfig struct {
	AccountSID string
	AuthToken  string
	From       string
	To         string
	APIBase    string
	Client     *http.Client
}

// Twilio delivers reset messages by SMS.
type Twilio struct {
	Config TwilioConfig
	client *http.Client
}

// NewTwilio creates a Twilio SMS sender.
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

// Configured reports whether Twilio credentials and a sender are present.
func (t *Twilio) Configured() bool {
	return t != nil &&
		strings.TrimSpace(t.Config.AccountSID) != "" &&
		strings.TrimSpace(t.Config.AuthToken) != "" &&
		strings.TrimSpace(t.Config.From) != ""
}

// SendSMS sends text to one phone number through Twilio.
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

// SendReset sends a formatted reset message by SMS.
func (t *Twilio) SendReset(ctx context.Context, to string, msg authapi.PasswordResetMessage) error {
	return t.SendSMS(ctx, to, ResetText(msg))
}

// SendPasswordReset sends the reset link and code to Config.To.
func (t *Twilio) SendPasswordReset(ctx context.Context, msg authapi.PasswordResetMessage) error {
	return t.SendReset(ctx, t.Config.To, msg)
}

// Multi delivers each reset message through every configured notifier.
type Multi struct {
	Notifiers []authapi.PasswordResetNotifier
}

// NewMulti returns a notifier that fans out to all non-nil notifiers.
func NewMulti(notifiers ...authapi.PasswordResetNotifier) *Multi {
	return &Multi{Notifiers: notifiers}
}

// SendPasswordReset sends through every configured notifier and joins failures.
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

func headerSafe(value string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(value))
}
