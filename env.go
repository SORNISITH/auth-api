package authapi

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ConfigFromEnv [Public]: builds Config from environment variables.
func ConfigFromEnv() (Config, error) {
	cfg := Config{
		SessionKey:    []byte(env("SESSION_KEY")),
		CookieName:    env("COOKIE_NAME"),
		PublicBaseURL: strings.TrimRight(env("PUBLIC_BASE_URL"), "/"),
		AdminEmails:   envList("ADMIN_EMAILS"),
		Providers:     ProvidersFromEnv(),
	}
	var errs []error
	if len(cfg.SessionKey) < 32 {
		errs = append(errs, errors.New("auth-api: SESSION_KEY must be at least 32 characters"))
	}
	for _, key := range envList("OLD_SESSION_KEYS") {
		if len(key) < 32 {
			errs = append(errs, errors.New("auth-api: OLD_SESSION_KEYS must be at least 32 characters each"))
		}
		cfg.OldSessionKeys = append(cfg.OldSessionKeys, []byte(key))
	}
	switch strings.ToLower(env("SESSION_MODE")) {
	case "", "jwt":
		cfg.SessionMode = SessionJWT
	case "cookie":
		cfg.SessionMode = SessionCookie
	default:
		errs = append(errs, errors.New("auth-api: SESSION_MODE must be jwt or cookie"))
	}
	var err error
	cfg.SessionTTL, err = envDuration("SESSION_TTL")
	errs = append(errs, err)
	cfg.AccessTokenTTL, err = envDuration("ACCESS_TOKEN_TTL")
	errs = append(errs, err)
	cfg.RefreshTokenTTL, err = envDuration("REFRESH_TOKEN_TTL")
	errs = append(errs, err)
	cfg.DevResetFallback, err = envBool("AUTH_DEV_RESET", false)
	errs = append(errs, err)
	cfg.CookieSecure, err = envBool("COOKIE_SECURE", strings.HasPrefix(cfg.PublicBaseURL, "https://"))
	errs = append(errs, err)
	return cfg, errors.Join(errs...)
}

// ProvidersFromEnv [Public]: builds the Google and Telegram providers from environment variables.
func ProvidersFromEnv() []Provider {
	var providers []Provider
	if id, secret := env("GOOGLE_CLIENT_ID"), env("GOOGLE_CLIENT_SECRET"); id != "" && secret != "" {
		providers = append(providers, NewGoogleProvider(GoogleConfig{
			ClientID: id, ClientSecret: secret, RedirectURL: env("GOOGLE_REDIRECT_URL"),
		}))
	}
	if token, bot := env("TELEGRAM_BOT_TOKEN"), env("TELEGRAM_BOT_USERNAME"); token != "" && bot != "" {
		providers = append(providers, NewTelegramProvider(TelegramConfig{
			BotToken: token, BotUsername: bot, RedirectURL: env("TELEGRAM_REDIRECT_URL"),
		}))
	}
	return providers
}

// env [Private]: reads one trimmed variable.
func env(name string) string { return strings.TrimSpace(os.Getenv(name)) }

// envList [Private]: reads a comma-separated variable.
func envList(name string) []string {
	var out []string
	for _, item := range strings.Split(env(name), ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

// envBool [Private]: reads a true/false variable.
func envBool(name string, fallback bool) (bool, error) {
	raw := env(name)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback, fmt.Errorf("auth-api: %s must be true or false (got %q)", name, raw)
	}
	return value, nil
}

// envDuration [Private]: reads a duration variable.
func envDuration(name string) (time.Duration, error) {
	raw := env(name)
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("auth-api: %s must be a positive duration like 24h (got %q)", name, raw)
	}
	return d, nil
}
