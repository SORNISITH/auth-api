package authapi

import (
	"strings"
	"testing"
	"time"
)

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("SESSION_KEY", "0123456789abcdef0123456789abcdef")
	t.Setenv("SESSION_MODE", "")
	t.Setenv("SESSION_TTL", "90m")
	t.Setenv("PUBLIC_BASE_URL", "https://example.com/")
	t.Setenv("COOKIE_SECURE", "")
	t.Setenv("ADMIN_EMAILS", "a@example.com, b@example.com")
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

func TestConfigFromEnvReportsEveryProblem(t *testing.T) {
	bad := map[string]string{
		"SESSION_KEY": "short", "OLD_SESSION_KEYS": "short", "SESSION_MODE": "bad", "SESSION_TTL": "bad",
		"ACCESS_TOKEN_TTL": "bad", "REFRESH_TOKEN_TTL": "bad", "AUTH_DEV_RESET": "maybe", "COOKIE_SECURE": "yes",
	}
	for name, value := range bad {
		t.Setenv(name, value)
	}
	_, err := ConfigFromEnv()
	if err == nil {
		t.Fatal("bad settings accepted")
	}
	for name := range bad {
		if !strings.Contains(err.Error(), "auth-api: "+name+" ") {
			t.Errorf("%s is not reported in: %v", name, err)
		}
	}
}
