package authapi

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ConfigFromEnv:
//
//	cfg, err := authapi.ConfigFromEnv()
//	cfg.Router, cfg.Database = router, store
//	cfg.Prefix = "/auth"
//	cfg.ResetNotifier = notify.FromEnv()
//	auth := authapi.New(cfg)
//
// Env: SESSION_KEY SESSION_MODE(jwt|cookie) SESSION_TTL ACCESS_TOKEN_TTL REFRESH_TOKEN_TTL
// PUBLIC_BASE_URL COOKIE_SECURE ADMIN_EMAILS AUTH_DEV_RESET + ProvidersFromEnv vars.
func ConfigFromEnv() (Config, error) {
	cfg := Config{
		SessionKey:       []byte(env("SESSION_KEY")),
		PublicBaseURL:    strings.TrimRight(env("PUBLIC_BASE_URL"), "/"),
		AdminEmails:      envList("ADMIN_EMAILS"),
		DevResetFallback: envBool("AUTH_DEV_RESET", false),
		Providers:        ProvidersFromEnv(),
	}
	if len(cfg.SessionKey) < 32 {
		return cfg, fmt.Errorf("auth-api: SESSION_KEY must be at least 32 characters")
	}
	switch strings.ToLower(env("SESSION_MODE")) {
	case "", "jwt":
		cfg.SessionMode = SessionJWT
	case "cookie":
		cfg.SessionMode = SessionCookie
	default:
		return cfg, fmt.Errorf("auth-api: SESSION_MODE must be jwt or cookie")
	}
	var err error
	if cfg.SessionTTL, err = envDuration("SESSION_TTL"); err != nil {
		return cfg, err
	}
	if cfg.AccessTokenTTL, err = envDuration("ACCESS_TOKEN_TTL"); err != nil {
		return cfg, err
	}
	if cfg.RefreshTokenTTL, err = envDuration("REFRESH_TOKEN_TTL"); err != nil {
		return cfg, err
	}
	cfg.CookieSecure = envBool("COOKIE_SECURE", strings.HasPrefix(cfg.PublicBaseURL, "https://"))
	return cfg, nil
}

// ProvidersFromEnv:
//
//	GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET GOOGLE_REDIRECT_URL
//	TELEGRAM_BOT_TOKEN TELEGRAM_BOT_USERNAME TELEGRAM_REDIRECT_URL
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

func env(name string) string { return strings.TrimSpace(os.Getenv(name)) }

func envList(name string) []string {
	var out []string
	for _, item := range strings.Split(env(name), ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func envBool(name string, fallback bool) bool {
	if value, err := strconv.ParseBool(env(name)); err == nil {
		return value
	}
	return fallback
}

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
