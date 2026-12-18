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
// TELEGRAM_BOT_TOKEN RESET_TELEGRAM_CHAT_ID
// TWILIO_ACCOUNT_SID TWILIO_AUTH_TOKEN TWILIO_FROM RESET_PHONE
func FromEnv() authapi.PasswordResetNotifier {
	env := func(name string) string { return strings.TrimSpace(os.Getenv(name)) }
	var list []authapi.PasswordResetNotifier
	if host := env("SMTP_HOST"); host != "" {
		port, err := strconv.Atoi(env("SMTP_PORT"))
		if err != nil || port <= 0 {
			port = 587
		}
		list = append(list, NewSMTP(SMTPConfig{
			Host: host, Port: port, Username: env("SMTP_USERNAME"),
			Password: os.Getenv("SMTP_PASSWORD"), From: env("SMTP_FROM"),
		}))
	}
	if token, chat := env("TELEGRAM_BOT_TOKEN"), env("RESET_TELEGRAM_CHAT_ID"); token != "" && chat != "" {
		list = append(list, NewTelegram(TelegramConfig{BotToken: token, ChatID: chat}))
	}
	if sid := env("TWILIO_ACCOUNT_SID"); sid != "" {
		list = append(list, NewTwilio(TwilioConfig{
			AccountSID: sid, AuthToken: os.Getenv("TWILIO_AUTH_TOKEN"),
			From: env("TWILIO_FROM"), To: env("RESET_PHONE"),
		}))
	}
	switch len(list) {
	case 0:
		return nil
	case 1:
		return list[0]
	default:
		return NewMulti(list...)
	}
}
