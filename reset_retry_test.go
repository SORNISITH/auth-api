package authapi_test

import (
	"context"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/SORNISITH/auth-api/database/sqlstore"
	"github.com/gin-gonic/gin"
)

type captureNotifier struct{ code chan string }

func (n *captureNotifier) SendPasswordReset(_ context.Context, msg authapi.PasswordResetMessage) error {
	n.code <- msg.Code
	return nil
}

func TestResetLinkSurvivesFailedSave(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	r, sent := gin.New(), &captureNotifier{code: make(chan string, 1)}
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: filepath.Join(t.TempDir(), "a.db")})
	m := authapi.New(authapi.Config{Router: r, Database: store, ResetNotifier: sent, PublicBaseURL: "http://x.test",
		SessionKey: []byte("0123456789abcdef0123456789abcdef"), SessionMode: authapi.SessionJWT})
	if err := m.Init(); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := m.AdminCreateUser(ctx, "ann@example.com", "ann", "password1"); err != nil {
		t.Fatal(err)
	}
	post := func(path string, form url.Values) int {
		req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	post("/api/forget", url.Values{"email": {"ann@example.com"}})
	reset := url.Values{"token": {<-sent.code}, "password": {"password2"}}

	if _, err := store.DB.Exec(`CREATE TRIGGER fail_save BEFORE UPDATE ON auth_users BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	if code := post("/api/reset", reset); code != 500 {
		t.Fatalf("failed save = %d", code)
	}
	if _, err := store.DB.Exec(`DROP TRIGGER fail_save`); err != nil {
		t.Fatal(err)
	}
	if code := post("/api/reset", reset); code != 303 {
		t.Fatalf("retry with same link = %d", code)
	}
	if code := post("/api/reset", reset); code != 400 {
		t.Fatalf("link used twice = %d", code)
	}
	if code := post("/api/login", url.Values{"email": {"ann@example.com"}, "password": {"password2"}}); code != 303 {
		t.Fatalf("login with new password = %d", code)
	}
}
