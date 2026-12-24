package notify

import (
	"os"
	"strconv"
	"strings"

	authapi "github.com/SORNISITH/auth-api"
)

// FromEnv:
//
//	cfg.ResetNotifier = notify.FromEnv() // nil when nothing is set
//
// Env: SMTP_HOST SMTP_PORT SMTP_USERNAME SMTP_PASSWORD SMTP_FROM
//
// Telegram / SMS: implement authapi.PasswordResetNotifier, look up the user's own chat or phone,
// then call Telegram.SendReset / Twilio.SendReset.
func FromEnv() authapi.PasswordResetNotifier {
	env := func(name string) string { return strings.TrimSpace(os.Getenv(name)) }
	if host := env("SMTP_HOST"); host != "" {
		port, err := strconv.Atoi(env("SMTP_PORT"))
		if err != nil || port <= 0 {
			port = 587
		}
		return NewSMTP(SMTPConfig{
			Host: host, Port: port, Username: env("SMTP_USERNAME"),
			Password: os.Getenv("SMTP_PASSWORD"), From: env("SMTP_FROM"),
		})
	}
	return nil
}
