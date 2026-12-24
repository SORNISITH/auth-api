package notify

import (
	"os"
	"strconv"
	"strings"

	authapi "github.com/SORNISITH/auth-api"
)

// FromEnv [Public]: builds the SMTP notifier from environment variables.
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
