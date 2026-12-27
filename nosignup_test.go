package authapi

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type noMail struct{}

func (noMail) SendEmailConfirm(context.Context, EmailConfirmMessage) error { return nil }

func TestNoSignUp(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r, store := gin.New(), &identityStore{memoryStore: newMemoryStore()}
	m := New(Config{Router: r, Database: store, NoSignUp: true, SessionKey: []byte(strings.Repeat("k", 32)), PublicBaseURL: "http://app.test", ConfirmNotifier: noMail{}, Providers: []Provider{emailProvider{}}})
	if err := m.Init(); err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	form := url.Values{"email": {"new@example.com"}, "username": {"dara"}, "password": {"password1"}}
	if w := post(r, "/api/register", form); w.Code != 404 {
		t.Error("sign-up form", w.Code)
	}
	if w := get("/register"); w.Code != 404 {
		t.Error("register page", w.Code)
	}
	if w := get("/login"); w.Code != 200 || strings.Contains(w.Body.String(), "/register") {
		t.Error("login page", w.Code)
	}

	// a confirm link from before
	hash, err := hashPassword("password1")
	if err != nil {
		t.Fatal(err)
	}
	token, err := m.seal("confirm link", confirmation{Email: "new@example.com", Username: "dara", Hash: hash, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if w := post(r, "/api/confirm", url.Values{"token": {token}, "password": {"password1"}}); w.Code != 403 {
		t.Error("old confirm link", w.Code, w.Body)
	}

	// another provider: only people with an account
	outside := func(email string) int {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/", nil)
		m.completeExternalAuth(c, ExternalUser{Provider: "fake", Subject: "1", Email: email})
		return c.Writer.Status()
	}
	for _, email := range []string{"new@example.com", ""} {
		if status := outside(email); status != 403 {
			t.Error("outside login", email, status)
		}
	}
	if _, err := store.FindUserByEmail(t.Context(), "new@example.com"); !errors.Is(err, ErrUserNotFound) {
		t.Error("an account was made", err)
	}
	if _, err := m.AdminCreateUser(t.Context(), "ann@example.com", "ann", "password1"); err != nil {
		t.Fatal(err)
	}
	if w := post(r, "/api/login", url.Values{"email": {"ann@example.com"}, "password": {"password1"}}); w.Code >= 400 {
		t.Error("login", w.Code)
	}
	if status := outside("ann@example.com"); status >= 400 {
		t.Error("ann has an account", status)
	}
}
