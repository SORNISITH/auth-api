package notify

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	authapi "github.com/SORNISITH/auth-api"
)

func testMessage() authapi.PasswordResetMessage {
	return authapi.PasswordResetMessage{
		UserID: "user-1", Email: "user@example.com", Username: "user",
		Link: "http://127.0.0.1:7273/auth/reset?token=abc123", Code: "abc123",
		ExpiresAt: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC),
	}
}

func TestResetTextIncludesLinkCodeAndExpiry(t *testing.T) {
	text := ResetText(testMessage())
	for _, want := range []string{"http://127.0.0.1:7273/auth/reset?token=abc123", "abc123", "15 Dec 2026"} {
		if !strings.Contains(text, want) {
			t.Fatalf("ResetText missing %q:\n%s", want, text)
		}
	}
}

func TestSMTPConfigured(t *testing.T) {
	if NewSMTP(SMTPConfig{}).Configured() {
		t.Fatal("SMTP should not be configured without host and from")
	}
	if !NewSMTP(SMTPConfig{Host: "localhost", From: "noreply@example.com"}).Configured() {
		t.Fatal("SMTP should be configured with host and from")
	}
}

func TestTelegramSendPasswordReset(t *testing.T) {
	var gotPath, gotChat, gotText string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = r.ParseForm()
		gotChat = r.PostFormValue("chat_id")
		gotText = r.PostFormValue("text")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	sender := NewTelegram(TelegramConfig{
		BotToken: "123:token", ChatID: "42", APIBase: server.URL, Client: server.Client(),
	})
	if err := sender.SendPasswordReset(context.Background(), testMessage()); err != nil {
		t.Fatalf("send: %v", err)
	}
	if gotPath != "/bot123:token/sendMessage" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotChat != "42" || !strings.Contains(gotText, "abc123") {
		t.Fatalf("chat = %q, text = %q", gotChat, gotText)
	}
}

func TestTwilioSendPasswordReset(t *testing.T) {
	var gotPath, gotUser, gotPass, gotTo, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotUser, gotPass, _ = r.BasicAuth()
		_ = r.ParseForm()
		gotTo = r.PostFormValue("To")
		gotBody = r.PostFormValue("Body")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"sid":"SM123"}`))
	}))
	defer server.Close()

	sender := NewTwilio(TwilioConfig{
		AccountSID: "AC123", AuthToken: "secret", From: "+15550000000",
		To: "+15551111111", APIBase: server.URL, Client: server.Client(),
	})
	if err := sender.SendPasswordReset(context.Background(), testMessage()); err != nil {
		t.Fatalf("send: %v", err)
	}
	if gotPath != "/2010-04-01/Accounts/AC123/Messages.json" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotUser != "AC123" || gotPass != "secret" {
		t.Fatalf("basic auth = %q / %q", gotUser, gotPass)
	}
	if gotTo != "+15551111111" || !strings.Contains(gotBody, "abc123") {
		t.Fatalf("to = %q, body = %q", gotTo, gotBody)
	}
}

func TestSMTPDialTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		time.Sleep(time.Second)
	}()
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("address: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	sender := NewSMTP(SMTPConfig{
		Host: host, Port: port, From: "noreply@example.com", Timeout: 150 * time.Millisecond,
	})
	start := time.Now()
	if err := sender.SendPasswordReset(context.Background(), testMessage()); err == nil {
		t.Fatal("expected a timeout error from a silent SMTP server")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SMTP send blocked for %v", elapsed)
	}
}

func TestSMTPRefusesAuthWithoutSTARTTLS(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = conn.Write([]byte("220 fake ESMTP\r\n"))
		_, _ = reader.ReadString('\n')
		_, _ = conn.Write([]byte("250-fake\r\n250 AUTH PLAIN\r\n"))
		_, _ = io.Copy(io.Discard, reader)
	}()
	host, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("address: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	sender := NewSMTP(SMTPConfig{
		Host: host, Port: port, Username: "user", Password: "secret",
		From: "noreply@example.com", Timeout: time.Second,
	})
	err = sender.SendPasswordReset(context.Background(), testMessage())
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("error = %v, want a refusal to send credentials without STARTTLS", err)
	}
}

func TestTelegramErrorRedactsToken(t *testing.T) {
	sender := NewTelegram(TelegramConfig{
		BotToken: "super-secret-token", ChatID: "42",
		APIBase: "http://127.0.0.1:1", Client: &http.Client{Timeout: time.Second},
	})
	err := sender.SendPasswordReset(context.Background(), testMessage())
	if err == nil {
		t.Fatal("expected a connection error")
	}
	if strings.Contains(err.Error(), "super-secret-token") {
		t.Fatalf("error leaks the bot token: %v", err)
	}
}

type fakeNotifier struct{ err error }

func (f fakeNotifier) SendPasswordReset(context.Context, authapi.PasswordResetMessage) error {
	return f.err
}

func TestMultiSendsToEveryNotifier(t *testing.T) {
	want := errors.New("telegram down")
	multi := NewMulti(fakeNotifier{}, nil, fakeNotifier{err: want})
	if err := multi.SendPasswordReset(context.Background(), testMessage()); err != nil {
		t.Fatalf("one successful channel should succeed, got %v", err)
	}
	if err := NewMulti(fakeNotifier{err: want}).SendPasswordReset(context.Background(), testMessage()); !errors.Is(err, want) {
		t.Fatalf("all failed: error = %v, want %v", err, want)
	}
	if err := NewMulti(nil).SendPasswordReset(context.Background(), testMessage()); err == nil {
		t.Fatal("Multi without notifiers should fail")
	}
}
