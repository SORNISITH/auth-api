package sqlstore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/gin-gonic/gin"
)

type mailbox struct {
	mu   sync.Mutex
	sent []authapi.EmailConfirmMessage
}

func (m *mailbox) SendEmailConfirm(_ context.Context, msg authapi.EmailConfirmMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

type accountApp struct {
	t      *testing.T
	router *gin.Engine
	module *authapi.Module
	mail   *mailbox
}

func newAccountApp(t *testing.T, change func(*authapi.Config)) accountApp {
	t.Helper()
	gin.SetMode(gin.TestMode)
	a := accountApp{t: t, router: gin.New(), mail: &mailbox{}}
	store := New(Config{DSN: filepath.Join(t.TempDir(), "account.db")})
	config := authapi.Config{
		Router: a.router, Database: store, SessionKey: []byte(strings.Repeat("k", 32)), SessionMode: authapi.SessionJWT,
		PublicBaseURL: "http://app.test", AdminEmails: []string{"root@example.com"}, EnableAccount: true, ConfirmNotifier: a.mail,
	}
	if change != nil {
		change(&config)
	}
	a.module = authapi.New(config)
	if err := a.module.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return a
}

func (a accountApp) post(path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	return request(a.router, "POST", path, form.Encode(), cookies...)
}

func (a accountApp) token(want int) string {
	a.t.Helper()
	if err := a.module.Close(context.Background()); err != nil {
		a.t.Fatal(err)
	}
	if len(a.mail.sent) != want {
		a.t.Fatalf("%d emails, want %d", len(a.mail.sent), want)
	}
	link, err := url.Parse(a.mail.sent[want-1].Link)
	if err != nil {
		a.t.Fatal(err)
	}
	return link.Query().Get("token")
}

func (a accountApp) user(email string) []*http.Cookie {
	a.t.Helper()
	if _, err := a.module.AdminCreateUser(context.Background(), email, "ann", "password1"); err != nil {
		a.t.Fatal(err)
	}
	return a.post("/api/login", url.Values{"email": {email}, "password": {"password1"}}).Result().Cookies()
}

func (a accountApp) want(name string, w *httptest.ResponseRecorder, code int) {
	a.t.Helper()
	if w.Code != code {
		a.t.Fatalf("%s = %d %s, want %d", name, w.Code, w.Body, code)
	}
}

func TestSignUpNeedsTheEmailLink(t *testing.T) {
	a := newAccountApp(t, nil)
	form := url.Values{"email": {"ann@example.com"}, "username": {"ann"}, "password": {"password1"}}
	first := a.post("/api/register", form)
	a.want("sign-up", first, 200)
	if len(first.Result().Cookies()) != 0 {
		t.Fatal("signed in before the email is confirmed")
	}
	token := a.token(1)
	if _, err := a.module.Database.FindUserByEmail(t.Context(), "ann@example.com"); err == nil {
		t.Fatal("account saved before the email is confirmed")
	}
	if strings.Contains(token, "ann") || strings.Contains(a.mail.sent[0].Link, "argon2") {
		t.Fatal("the link shows its content")
	}
	a.want("page", request(a.router, "GET", "/confirm?token="+token, ""), 200)
	a.want("wrong password", a.post("/api/confirm", url.Values{"token": {token}, "password": {"password2"}}), 401)
	a.want("changed token", a.post("/api/confirm", url.Values{"token": {token[:20] + "A" + token[21:] + "x"}, "password": {"password1"}}), 400)
	done := a.post("/api/confirm", url.Values{"token": {token}, "password": {"password1"}})
	a.want("confirm", done, 303)
	a.want("signed in", request(a.router, "GET", "/account", "", done.Result().Cookies()...), 200)
	a.want("link again", a.post("/api/confirm", url.Values{"token": {token}, "password": {"password1"}}), 409)

	again := a.post("/api/register", form)
	if again.Code != first.Code || again.Body.String() != first.Body.String() {
		t.Fatal("the reply tells that the email has an account")
	}
	a.token(1)
}

func TestExpiredAndAdminLinks(t *testing.T) {
	a := newAccountApp(t, nil)
	form := url.Values{"email": {"ann@example.com"}, "username": {"ann"}, "password": {"password1"}}
	a.post("/api/register", form)
	token := a.token(1)
	a.module.AdminEmails = append(a.module.AdminEmails, "ann@example.com")
	a.want("email became admin", a.post("/api/confirm", url.Values{"token": {token}, "password": {"password1"}}), 400)
	a.module.AdminEmails = a.module.AdminEmails[:1]
	a.module.OldSessionKeys, a.module.SessionKey = [][]byte{a.module.SessionKey}, []byte(strings.Repeat("n", 32))
	a.want("after a key change", a.post("/api/confirm", url.Values{"token": {token}, "password": {"password1"}}), 303)
}

func TestAccountPage(t *testing.T) {
	a := newAccountApp(t, nil)
	cookies := a.user("ann@example.com")
	other := a.post("/api/login", url.Values{"email": {"ann@example.com"}, "password": {"password1"}}).Result().Cookies()
	a.want("signed out page", request(a.router, "GET", "/account", ""), 303)
	a.want("signed out", a.post("/api/account/name", url.Values{"username": {"bob"}}), 401)
	a.want("name", a.post("/api/account/name", url.Values{"username": {"bob"}}, cookies...), 303)
	if page := request(a.router, "GET", "/account", "", cookies...).Body.String(); !strings.Contains(page, "bob, ann@example.com") {
		t.Fatal(page)
	}

	password := url.Values{"current": {"wrong"}, "password": {"password2"}, "confirm": {"password2"}}
	a.want("wrong password", a.post("/api/account/password", password, cookies...), 401)
	password.Set("current", "password1")
	changed := a.post("/api/account/password", password, cookies...)
	a.want("password", changed, 200)
	a.want("other device", request(a.router, "GET", "/account", "", other...), 303)
	cookies = changed.Result().Cookies()
	a.want("this device", request(a.router, "GET", "/account", "", cookies...), 200)

	email := url.Values{"email": {"new@example.com"}, "current": {"password2"}}
	a.want("admin email", a.post("/api/account/email", url.Values{"email": {"root@example.com"}, "current": {"password2"}}, cookies...), 409)
	a.want("email", a.post("/api/account/email", email, cookies...), 200)
	token := a.token(1)
	if _, err := a.module.Database.FindUserByEmail(t.Context(), "new@example.com"); err == nil {
		t.Fatal("email changed before it is confirmed")
	}
	bob := a.user("bob@example.com")
	a.want("another user opens the link", a.post("/api/confirm", url.Values{"token": {token}}, bob...), 401)
	a.want("confirm", a.post("/api/confirm", url.Values{"token": {token}}, cookies...), 303)
	if _, err := a.module.Database.FindUserByEmail(t.Context(), "new@example.com"); err != nil {
		t.Fatal(err)
	}
	a.want("link again", a.post("/api/confirm", url.Values{"token": {token}}, cookies...), 400)
}

func TestDeleteAccount(t *testing.T) {
	refuse, seen := true, ""
	a := newAccountApp(t, func(c *authapi.Config) {
		c.OnDelete = func(_ context.Context, user authapi.User) error {
			seen = user.Email
			if refuse {
				return authapi.DeleteRefused("Cancel your subscription first.")
			}
			return nil
		}
	})
	cookies := a.user("ann@example.com")
	form := url.Values{"current": {"password1"}}
	a.want("without DELETE", a.post("/api/account/delete", form, cookies...), 400)
	form.Set("sure", "DELETE")
	if w := a.post("/api/account/delete", form, cookies...); w.Code != 409 || !strings.Contains(w.Body.String(), "Cancel your subscription") || seen != "ann@example.com" {
		t.Fatal(w.Code, w.Body, seen)
	}
	refuse = false
	a.want("wrong password", a.post("/api/account/delete", url.Values{"sure": {"DELETE"}, "current": {"x"}}, cookies...), 401)
	a.want("delete", a.post("/api/account/delete", form, cookies...), 303)
	if _, err := a.module.Database.FindUserByEmail(t.Context(), "ann@example.com"); err == nil {
		t.Fatal("still there")
	}
	a.want("session", request(a.router, "GET", "/account", "", cookies...), 303)
	root := a.user("root@example.com")
	a.want("admin", a.post("/api/account/delete", form, root...), 403)
}

func TestAccountIsOffByDefault(t *testing.T) {
	router, _ := httpModule(t, time.Minute)
	for _, path := range []string{"/account", "/confirm"} {
		router.GET(path, func(c *gin.Context) { c.Status(204) }) // panics when the module uses the path
	}
	if w := request(router, "GET", "/confirm", ""); w.Code != 204 {
		t.Fatal(w.Code)
	}
}

func TestNewEmailEndsResetLinks(t *testing.T) {
	a := newAccountApp(t, nil)
	a.user("ann@example.com")
	store, ctx := a.module.Database.(*Store), t.Context()
	user, _ := store.FindUserByEmail(ctx, "ann@example.com")
	if err := store.CreatePasswordReset(ctx, user.ID, "hash", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateUser(ctx, user.ID, "new@example.com", "ann"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ResetPassword(ctx, "hash", []byte("x")); err == nil {
		t.Fatal("the old mailbox can still reset the password")
	}
}
