package authapi_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/SORNISITH/auth-api/database/sqlstore"
	"github.com/gin-gonic/gin"
)

func TestAdminPasswordLink(t *testing.T) {
	r := gin.New()
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: filepath.Join(t.TempDir(), "a.db")})
	m := authapi.New(authapi.Config{Router: r, Database: store, PublicBaseURL: "http://x.test", SessionKey: []byte("0123456789abcdef0123456789abcdef")})
	if err := m.Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AdminCreateUser(t.Context(), "ann@example.com", "ann", "password123"); err != nil {
		t.Fatal(err)
	}
	set := func(link string) int {
		at, err := url.Parse(link)
		if err != nil || !strings.HasPrefix(link, "http://x.test"+m.Routes.ResetPage+"?token=") {
			t.Fatal(link, err)
		}
		form := url.Values{"token": {at.Query().Get("token")}, "password": {"new-password"}, "confirm": {"new-password"}}
		q := httptest.NewRequest("POST", m.Routes.ResetBackend, strings.NewReader(form.Encode()))
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, q)
		return w.Code
	}
	old, _ := m.AdminPasswordLink(t.Context(), "Ann@example.com", time.Hour)
	link, err := m.AdminPasswordLink(t.Context(), "ann@example.com", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if set(old) != http.StatusBadRequest || set(link) >= 400 || set(link) != http.StatusBadRequest {
		t.Error("a link must work once and only the newest")
	}
	late, _ := m.AdminPasswordLink(t.Context(), "ann@example.com", -time.Hour)
	if set(late) != http.StatusBadRequest {
		t.Error("an old link works")
	}
	if _, err := m.AdminPasswordLink(t.Context(), "nobody@example.com", time.Hour); !errors.Is(err, authapi.ErrUserNotFound) {
		t.Error(err)
	}
}
