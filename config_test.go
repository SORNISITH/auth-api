package authapi_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/SORNISITH/auth-api/database/sqlstore"
	"github.com/gin-gonic/gin"
)

func TestOldSessionKeysKeepUsersSignedIn(t *testing.T) {
	oldKey, newKey := []byte(strings.Repeat("o", 32)), []byte(strings.Repeat("n", 32))
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: t.TempDir() + "/auth.db"})
	t.Cleanup(func() { _ = store.Close() })
	app := func(mode authapi.SessionMode, key []byte, old ...[]byte) *gin.Engine {
		router := gin.New()
		auth := authapi.New(authapi.Config{Router: router, Database: store, SessionKey: key, OldSessionKeys: old, SessionMode: mode, CookieName: "sid"})
		if err := auth.Init(); err != nil {
			t.Fatal(err)
		}
		router.GET("/me", auth.RequireAuth(), func(c *gin.Context) { c.Status(http.StatusOK) })
		return router
	}
	for _, mode := range []authapi.SessionMode{authapi.SessionJWT, authapi.SessionCookie} {
		signIn := func(router *gin.Engine) *http.Cookie {
			form := url.Values{"email": {string(mode) + "@example.com"}, "username": {"tester"}, "password": {"password123"}, "confirm": {"password123"}}
			for _, path := range []string{"/api/register", "/api/login"} {
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				for _, cookie := range w.Result().Cookies() {
					if cookie.Name == "sid" && cookie.Value != "" {
						return cookie
					}
				}
			}
			t.Fatal("no session cookie")
			return nil
		}
		get := func(router *gin.Engine, cookie *http.Cookie) int {
			req := httptest.NewRequest(http.MethodGet, "/me", nil)
			req.AddCookie(cookie)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			return w.Code
		}
		rotated := app(mode, newKey, oldKey)
		oldCookie := signIn(app(mode, oldKey))
		if code := get(rotated, oldCookie); code != http.StatusOK {
			t.Errorf("%s: old key listed: got %d", mode, code)
		}
		if code := get(app(mode, newKey), oldCookie); code != http.StatusSeeOther {
			t.Errorf("%s: old key not listed: got %d", mode, code)
		}
		if code := get(app(mode, newKey), signIn(rotated)); code != http.StatusOK {
			t.Errorf("%s: new sessions are not signed with the new key: got %d", mode, code)
		}
	}
}

func TestInitRejectsBadConfig(t *testing.T) {
	for name, change := range map[string]func(*authapi.Config){
		"short old key":   func(c *authapi.Config) { c.OldSessionKeys = [][]byte{[]byte("short")} },
		"bad cookie name": func(c *authapi.Config) { c.CookieName = "my cookie" },
	} {
		store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: t.TempDir() + "/auth.db"})
		config := authapi.Config{Router: gin.New(), Database: store, SessionKey: []byte(strings.Repeat("k", 32))}
		change(&config)
		if err := authapi.New(config).Init(); err == nil {
			t.Errorf("%s accepted", name)
		}
		_ = store.Close()
	}
}

func TestLogger(t *testing.T) {
	var out bytes.Buffer
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: t.TempDir() + "/auth.db"})
	t.Cleanup(func() { _ = store.Close() })
	router := gin.New()
	auth := authapi.New(authapi.Config{Router: router, Database: store, SessionKey: []byte(strings.Repeat("k", 32)), Logger: slog.New(slog.NewJSONHandler(&out, nil))})
	if err := auth.Init(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/forget", strings.NewReader("email=a%40example.com"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	router.ServeHTTP(httptest.NewRecorder(), req)
	if !strings.Contains(out.String(), "no delivery method") {
		t.Fatalf("log = %q", out.String())
	}
}
