package authapi

import (
	"testing"
	"time"
)

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("SESSION_KEY", "0123456789abcdef0123456789abcdef")
	t.Setenv("SESSION_MODE", "")
	t.Setenv("SESSION_TTL", "90m")
	t.Setenv("PUBLIC_BASE_URL", "https://example.com/")
	t.Setenv("COOKIE_SECURE", "")
	t.Setenv("ADMIN_EMAILS", "a@x.com, b@x.com")
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SessionMode != SessionJWT || cfg.SessionTTL != 90*time.Minute || !cfg.CookieSecure ||
		cfg.PublicBaseURL != "https://example.com" || len(cfg.AdminEmails) != 2 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	t.Setenv("SESSION_TTL", "bad")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("bad SESSION_TTL accepted")
	}
	t.Setenv("SESSION_KEY", "short")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("short SESSION_KEY accepted")
	}
}
