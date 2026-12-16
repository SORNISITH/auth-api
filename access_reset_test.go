package authapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type memoryStore struct {
	mu     sync.Mutex
	users  map[string]User
	resets map[string]resetEntry
	nextID int
}

type resetEntry struct {
	userID    string
	expiresAt time.Time
}

func newMemoryStore() *memoryStore {
	return &memoryStore{users: make(map[string]User), resets: make(map[string]resetEntry)}
}

func (s *memoryStore) CreateUser(_ context.Context, email, username string, passwordHash []byte) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.users[email]; exists {
		return User{}, errors.New("email already exists")
	}
	s.nextID++
	user := User{ID: string(rune('a' + s.nextID)), Email: email, Username: username, PasswordHash: passwordHash}
	s.users[email] = user
	return user, nil
}

func (s *memoryStore) FindUserByEmail(_ context.Context, email string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, exists := s.users[email]
	if !exists {
		return User{}, ErrUserNotFound
	}
	return user, nil
}

func (s *memoryStore) CreatePasswordReset(_ context.Context, userID, tokenHash string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resets[tokenHash] = resetEntry{userID: userID, expiresAt: expiresAt}
	return nil
}

func (s *memoryStore) ConsumePasswordReset(_ context.Context, tokenHash string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, exists := s.resets[tokenHash]
	if !exists || time.Now().After(entry.expiresAt) {
		return User{}, ErrInvalidResetToken
	}
	delete(s.resets, tokenHash)
	for _, user := range s.users {
		if user.ID == entry.userID {
			return user, nil
		}
	}
	return User{}, ErrUserNotFound
}

func (s *memoryStore) UpdatePassword(_ context.Context, userID string, passwordHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for email, user := range s.users {
		if user.ID == userID {
			user.PasswordHash = passwordHash
			s.users[email] = user
			return nil
		}
	}
	return ErrUserNotFound
}

type stubFrontend struct{}

func (stubFrontend) Mount(router gin.IRouter, config FrontendConfig) error {
	router.GET(config.Routes.LoginPage, func(c *gin.Context) { c.String(http.StatusOK, "login") })
	router.GET(config.Routes.ResetPage, func(c *gin.Context) { c.String(http.StatusOK, "reset") })
	return nil
}

func newTestModule(t *testing.T, store Store) (*Module, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	module := New(Config{
		Router:           router,
		Database:         store,
		UI:               stubFrontend{},
		Prefix:           "/auth",
		SessionKey:       []byte("01234567890123456789012345678901"),
		PublicBaseURL:    "http://127.0.0.1:7273",
		DevResetFallback: true,
	})
	if err := module.Init(); err != nil {
		t.Fatalf("init module: %v", err)
	}
	return module, router
}

func TestForgotAndResetPassword(t *testing.T) {
	store := newMemoryStore()
	_, router := newTestModule(t, store)

	register := httptest.NewRequest(http.MethodPost, "/auth/api/register", strings.NewReader(url.Values{
		"email": {"reset@example.com"}, "username": {"resetter"}, "password": {"oldpassword123"},
	}.Encode()))
	register.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, register)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("register status = %d, body = %s", recorder.Code, recorder.Body.String())
	}

	forgot := httptest.NewRequest(http.MethodPost, "/auth/api/forget", strings.NewReader(url.Values{"email": {"reset@example.com"}}.Encode()))
	forgot.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	forgot.RemoteAddr = "127.0.0.1:4321"
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, forgot)
	if recorder.Code != http.StatusOK {
		t.Fatalf("forgot status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	match := regexp.MustCompile(`token=([A-Za-z0-9_-]+)`).FindStringSubmatch(recorder.Body.String())
	if len(match) != 2 {
		t.Fatalf("expected reset token in response, got %s", recorder.Body.String())
	}
	token := match[1]

	reset := httptest.NewRequest(http.MethodPost, "/auth/api/reset", strings.NewReader(url.Values{
		"token": {token}, "password": {"newpassword123"}, "confirm": {"newpassword123"},
	}.Encode()))
	reset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, reset)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("reset status = %d, body = %s", recorder.Code, recorder.Body.String())
	}

	login := httptest.NewRequest(http.MethodPost, "/auth/api/login", strings.NewReader(url.Values{
		"email": {"reset@example.com"}, "password": {"newpassword123"},
	}.Encode()))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, login)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("login with new password status = %d, body = %s", recorder.Code, recorder.Body.String())
	}

	// A consumed token cannot be reused.
	reuse := httptest.NewRequest(http.MethodPost, "/auth/api/reset", strings.NewReader(url.Values{
		"token": {token}, "password": {"another12345"}, "confirm": {"another12345"},
	}.Encode()))
	reuse.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, reuse)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("reused token status = %d, want 400", recorder.Code)
	}
}

func TestAuthMiddlewareInjection(t *testing.T) {
	store := newMemoryStore()
	module, router := newTestModule(t, store)
	router.GET("/api/protected", module.RequireAuth(), func(c *gin.Context) {
		user, ok := CurrentUser(c)
		if !ok {
			c.String(http.StatusInternalServerError, "missing user")
			return
		}
		c.String(http.StatusOK, user.Email)
	})
	router.GET("/optional", module.InjectUser(), func(c *gin.Context) {
		user, ok := CurrentUser(c)
		c.JSON(http.StatusOK, gin.H{"authenticated": ok, "email": user.Email})
	})

	anonymous := httptest.NewRecorder()
	router.ServeHTTP(anonymous, httptest.NewRequest(http.MethodGet, "/api/protected", nil))
	if anonymous.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous protected status = %d, want 401", anonymous.Code)
	}

	optional := httptest.NewRecorder()
	router.ServeHTTP(optional, httptest.NewRequest(http.MethodGet, "/optional", nil))
	if optional.Code != http.StatusOK || !strings.Contains(optional.Body.String(), `"authenticated":false`) {
		t.Fatalf("optional anonymous response = %d %s", optional.Code, optional.Body.String())
	}

	register := httptest.NewRequest(http.MethodPost, "/auth/api/register", strings.NewReader(url.Values{
		"email": {"member@example.com"}, "username": {"member"}, "password": {"password123"},
	}.Encode()))
	register.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, register)
	cookies := recorder.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}

	protected := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	protected.AddCookie(cookies[0])
	page := httptest.NewRecorder()
	router.ServeHTTP(page, protected)
	if page.Code != http.StatusOK || page.Body.String() != "member@example.com" {
		t.Fatalf("protected authed response = %d %s", page.Code, page.Body.String())
	}

	optionalAuthed := httptest.NewRequest(http.MethodGet, "/optional", nil)
	optionalAuthed.AddCookie(cookies[0])
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, optionalAuthed)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"authenticated":true`) || !strings.Contains(recorder.Body.String(), "member@example.com") {
		t.Fatalf("optional authed response = %d %s", recorder.Code, recorder.Body.String())
	}
}

type recordingNotifier struct {
	msg PasswordResetMessage
}

func (n *recordingNotifier) SendPasswordReset(_ context.Context, msg PasswordResetMessage) error {
	n.msg = msg
	return nil
}

func TestForgotPasswordNotifierAndCodeReset(t *testing.T) {
	store := newMemoryStore()
	module, router := newTestModule(t, store)
	notifier := &recordingNotifier{}
	module.ResetNotifier = notifier

	register := httptest.NewRequest(http.MethodPost, "/auth/api/register", strings.NewReader(url.Values{
		"email": {"code@example.com"}, "username": {"coder"}, "password": {"oldpassword123"},
	}.Encode()))
	register.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, register)

	forgot := httptest.NewRequest(http.MethodPost, "/auth/api/forget", strings.NewReader(url.Values{"email": {"code@example.com"}}.Encode()))
	forgot.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, forgot)
	if recorder.Code != http.StatusOK {
		t.Fatalf("forgot status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if notifier.msg.Code == "" || notifier.msg.Email != "code@example.com" {
		t.Fatalf("notifier message = %+v", notifier.msg)
	}
	if !strings.Contains(notifier.msg.Link, "token="+notifier.msg.Code) {
		t.Fatalf("link %q does not contain code %q", notifier.msg.Link, notifier.msg.Code)
	}
	if !notifier.msg.ExpiresAt.After(time.Now()) {
		t.Fatalf("expiry = %v", notifier.msg.ExpiresAt)
	}

	reset := httptest.NewRequest(http.MethodPost, "/auth/api/reset", strings.NewReader(url.Values{
		"code": {notifier.msg.Code}, "password": {"newpassword123"}, "confirm": {"newpassword123"},
	}.Encode()))
	reset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, reset)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("code reset status = %d, body = %s", recorder.Code, recorder.Body.String())
	}

	login := httptest.NewRequest(http.MethodPost, "/auth/api/login", strings.NewReader(url.Values{
		"email": {"code@example.com"}, "password": {"newpassword123"},
	}.Encode()))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder = httptest.NewRecorder()
	router.ServeHTTP(recorder, login)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("login with new password status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
}
