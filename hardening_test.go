package authapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type emailProvider struct{}

func (emailProvider) Name() string  { return "fake" }
func (emailProvider) Label() string { return "Fake" }
func (emailProvider) VerifyCallback(v url.Values) (ExternalUser, error) {
	return ExternalUser{Subject: "1", Email: v.Get("email"), Name: "Sok Dara"}, nil
}

type identityStore struct {
	*memoryStore
	linked string
}

func (s *identityStore) FindUserByProvider(context.Context, string, string) (User, error) {
	return User{}, ErrIdentityNotFound
}
func (s *identityStore) LinkProvider(_ context.Context, id, _, _ string) error {
	s.linked = id
	return nil
}
func (s *identityStore) CreateUserWithProvider(ctx context.Context, email, name, _, _ string) (User, error) {
	return s.CreateUser(ctx, email, name, nil)
}

type failingNotifier struct{}

func (failingNotifier) SendPasswordReset(context.Context, PasswordResetMessage) error {
	panic("smtp down")
}

func post(h http.Handler, path string, form url.Values, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i+1 < len(header); i += 2 {
		if header[i] == "Host" {
			r.Host = header[i+1]
		} else {
			r.Header.Set(header[i], header[i+1])
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAdminEmailCannotRegisterOrBeProbed(t *testing.T) {
	m, r := newTestModule(t, newMemoryStore())
	m.AdminEmails = []string{"Root@example.com"}
	if w := post(r, "/auth/api/register", url.Values{"email": {"root@example.com"}, "username": {"root"}, "password": {"password1"}}); w.Code != http.StatusConflict {
		t.Fatalf("admin email registered: %d", w.Code)
	}
	if _, err := m.AdminCreateUser(context.Background(), "root@example.com", "root", "password1"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AdminCreateUser(context.Background(), "ann@example.com", "ann", "password1"); err != nil {
		t.Fatal(err)
	}
	admin := post(r, "/auth/api/admin", url.Values{"email": {"root@example.com"}, "password": {"wrong-pass"}})
	other := post(r, "/auth/api/admin", url.Values{"email": {"ann@example.com"}, "password": {"password1"}})
	if admin.Code != http.StatusUnauthorized || other.Code != admin.Code || other.Body.String() != admin.Body.String() {
		t.Fatalf("admin login differs: %d %d", admin.Code, other.Code)
	}
	if w := post(r, "/auth/api/admin", url.Values{"email": {"root@example.com"}, "password": {"password1"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("admin login = %d", w.Code)
	}
}

func TestProviderLinkDropsUnverifiedPassword(t *testing.T) {
	store := &identityStore{memoryStore: newMemoryStore()}
	m, r := newTestModule(t, store)
	m.providers["fake"] = emailProvider{}
	r.GET("/cb/:provider", m.providerCallback)
	creds := url.Values{"email": {"victim@example.com"}, "username": {"someone"}, "password": {"password1"}}
	post(r, "/auth/api/register", creds)
	var name string
	m.OnLogin = func(c *gin.Context, _ User) { external, _ := External(c); name = external.Name }
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/cb/fake?email=victim@example.com", nil))
	if name != "Sok Dara" {
		t.Errorf("name of the provider = %q", name)
	}
	if w.Code != http.StatusSeeOther || store.linked == "" {
		t.Fatalf("provider sign-in = %d linked=%q", w.Code, store.linked)
	}
	if w := post(r, "/auth/api/login", creds); w.Code != http.StatusUnauthorized {
		t.Fatalf("old password still works: %d", w.Code)
	}
}

func TestOriginCheckedPerRequest(t *testing.T) {
	m, _ := newTestModule(t, newMemoryStore())
	m.PublicBaseURL = ""
	guard := m.sameOriginGuard()
	_, r := newTestModule(t, newMemoryStore())
	r.POST("/x", guard, func(c *gin.Context) { c.Status(http.StatusNoContent) })
	for _, host := range []string{"evil.test", "app.test"} {
		if w := post(r, "/x", nil, "Host", host, "Origin", "http://"+host); w.Code != http.StatusNoContent {
			t.Fatalf("%s = %d", host, w.Code)
		}
	}
	if w := post(r, "/x", nil, "Host", "app.test", "Origin", "http://evil.test"); w.Code != http.StatusForbidden {
		t.Fatalf("cross-site = %d", w.Code)
	}
}

func TestDevResetHiddenBehindProxyAndSameText(t *testing.T) {
	m, r := newTestModule(t, newMemoryStore())
	post(r, "/auth/api/register", url.Values{"email": {"known@example.com"}, "username": {"known"}, "password": {"password1"}})
	form := url.Values{"email": {"known@example.com"}}
	if w := post(r, "/auth/api/forget", form); !strings.Contains(w.Body.String(), "token=") {
		t.Fatal("local dev reset link missing")
	}
	if w := post(r, "/auth/api/forget", form, "X-Forwarded-For", "203.0.113.9"); strings.Contains(w.Body.String(), "token=") {
		t.Fatal("reset link leaked to a proxied visitor")
	}
	m.ResetNotifier = failingNotifier{}
	known, unknown := post(r, "/auth/api/forget", form), post(r, "/auth/api/forget", url.Values{"email": {"nobody@example.com"}})
	if known.Code != unknown.Code || known.Body.String() != unknown.Body.String() {
		t.Fatalf("answers differ: %s / %s", known.Body, unknown.Body)
	}
}

func TestLoginLimitPerIP(t *testing.T) {
	m, r := newTestModule(t, newMemoryStore())
	m.LoginRateLimit = 1
	for i := 0; i < 11; i++ {
		w := post(r, "/auth/api/login", url.Values{"email": {string(rune('a'+i)) + "@example.com"}, "password": {"password1"}})
		if want := map[bool]int{true: http.StatusTooManyRequests, false: http.StatusUnauthorized}[i == 10]; w.Code != want {
			t.Fatalf("login %d = %d, want %d", i, w.Code, want)
		}
	}
}

func TestLoginLimitPerEmail(t *testing.T) {
	_, r := newTestModule(t, newMemoryStore())
	for i := 0; i < 101; i++ {
		w := post(r, "/auth/api/login", url.Values{"email": {"a@example.com"}, "password": {"wrong-pass"}}, "X-Forwarded-For", fmt.Sprintf("10.0.0.%d", i))
		if want := map[bool]int{true: http.StatusTooManyRequests, false: http.StatusUnauthorized}[i == 100]; w.Code != want {
			t.Fatalf("login %d = %d, want %d", i, w.Code, want)
		}
	}
}
