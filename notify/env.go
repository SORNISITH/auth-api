package notify

import (
	"os"
	"strconv"
	"strings"

	authapi "github.com/SORNISITH/auth-api"
)

// FromEnv [Public]: builds the SMTP notifier from environment variables, nil without SMTP_HOST.
func FromEnv() authapi.PasswordResetNotifier {
	if s := smtpFromEnv(); s != nil {
		return s
	}
	return nil
}

// ConfirmFromEnv [Public]: same as FromEnv, for Config.ConfirmNotifier.
func ConfirmFromEnv() authapi.EmailConfirmNotifier {
	if s := smtpFromEnv(); s != nil {
		return s
	}
	return nil
}

// smtpFromEnv [Private]: reads the SMTP_* variables, nil without SMTP_HOST.
func smtpFromEnv() *SMTP {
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
