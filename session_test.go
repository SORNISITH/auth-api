package authapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type sessionMemoryStore struct {
	*memoryStore
	mu       sync.Mutex
	sessions map[string]Session
}

func newSessionMemoryStore() *sessionMemoryStore {
	return &sessionMemoryStore{memoryStore: newMemoryStore(), sessions: make(map[string]Session)}
}

func (s *sessionMemoryStore) CreateSession(_ context.Context, session Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[session.ID] = session
	return nil
}

func (s *sessionMemoryStore) FindSession(_ context.Context, id string) (Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[id]
	if !ok || time.Now().After(session.ExpiresAt) {
		return Session{}, ErrSessionNotFound
	}
	return session, nil
}

func (s *sessionMemoryStore) DeleteSession(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
	return nil
}

func (s *sessionMemoryStore) DeleteUserSessions(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, session := range s.sessions {
		if session.UserID == userID {
			delete(s.sessions, id)
		}
	}
	return nil
}

func TestSessionSelfTest(t *testing.T) {
	module := New(Config{SessionKey: []byte("01234567890123456789012345678901")})
	if err := module.SessionSelfTest(); err != nil {
		t.Fatalf("self test: %v", err)
	}
	module.SessionKey = []byte("too-short")
	if err := module.SessionSelfTest(); err == nil {
		t.Fatal("expected a short session key to fail the self test")
	}
}

func TestSessionUserRejectsWeakAndRevocableTokens(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	context, _ := gin.CreateTestContext(httptest.NewRecorder())
	context.Request = request
	weakToken, err := signSession(sessionClaims{Subject: "user", ExpiresAt: time.Now().Add(time.Minute).Unix()}, []byte("weak"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+weakToken)
	if _, _, ok := SessionUser(context, "session", []byte("weak")); ok {
		t.Fatal("accepted a token signed with a weak key")
	}

	key := []byte("01234567890123456789012345678901")
	revocableToken, err := signSession(sessionClaims{Subject: "user", ID: "session-id", ExpiresAt: time.Now().Add(time.Minute).Unix()}, key)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+revocableToken)
	if _, _, ok := SessionUser(context, "session", key); ok {
		t.Fatal("accepted a revocable token without checking its session record")
	}
}

func newSessionTestModule(t *testing.T, store Store) (*Module, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	module := New(Config{
		Router:           router,
		Database:         store,
		UI:               stubFrontend{},
		Prefix:           "/auth",
		SessionKey:       []byte("01234567890123456789012345678901"),
		SessionMode:      SessionJWT,
		PublicBaseURL:    "http://127.0.0.1:7273",
		DevResetFallback: true,
	})
	if err := module.Init(); err != nil {
		t.Fatalf("init module: %v", err)
	}
	router.GET("/api/protected", module.RequireAuth(), func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})
	return module, router
}

func postForm(router *gin.Engine, path string, values url.Values) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.RemoteAddr = "127.0.0.1:4321"
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	return recorder
}

func serveStatus(router *gin.Engine, request *http.Request) int {
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	return recorder.Code
}

func TestJWTSessionIsRevocable(t *testing.T) {
	store := newSessionMemoryStore()
	_, router := newSessionTestModule(t, store)

	registered := postForm(router, "/auth/api/register", url.Values{
		"email": {"jwt@example.com"}, "username": {"jwtuser"}, "password": {"password123"},
	})
	cookies := registered.Result().Cookies()
	if len(cookies) == 0 || strings.Count(cookies[0].Value, ".") != 2 {
		t.Fatalf("expected a JWT session cookie, got %v", cookies)
	}
	token := cookies[0].Value

	authed := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	authed.AddCookie(cookies[0])
	if code := serveStatus(router, authed); code != http.StatusOK {
		t.Fatalf("cookie session status = %d", code)
	}

	bearer := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	bearer.Header.Set("Authorization", "Bearer "+token)
	if code := serveStatus(router, bearer); code != http.StatusOK {
		t.Fatalf("bearer session status = %d", code)
	}

	tampered := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	tampered.Header.Set("Authorization", "Bearer "+token+"x")
	if code := serveStatus(router, tampered); code != http.StatusUnauthorized {
		t.Fatalf("tampered session status = %d, want 401", code)
	}

	forgot := postForm(router, "/auth/api/forget", url.Values{"email": {"jwt@example.com"}})
	body := forgot.Body.String()
	start := strings.Index(body, "token=")
	if start < 0 {
		t.Fatalf("dev reset token missing: %s", body)
	}
	resetToken := body[start+len("token="):]
	if end := strings.IndexAny(resetToken, `"<`); end >= 0 {
		resetToken = resetToken[:end]
	}
	if reset := postForm(router, "/auth/api/reset", url.Values{
		"token": {resetToken}, "password": {"newpassword123"}, "confirm": {"newpassword123"},
	}); reset.Code != http.StatusSeeOther {
		t.Fatalf("reset status = %d, body = %s", reset.Code, reset.Body.String())
	}
	replayed := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	replayed.Header.Set("Authorization", "Bearer "+token)
	if code := serveStatus(router, replayed); code != http.StatusUnauthorized {
		t.Fatalf("session after password reset status = %d, want 401", code)
	}
}

func TestLogoutRevokesSessionAndCSRFGuard(t *testing.T) {
	store := newSessionMemoryStore()
	_, router := newSessionTestModule(t, store)
	registered := postForm(router, "/auth/api/register", url.Values{
		"email": {"logout@example.com"}, "username": {"logoutuser"}, "password": {"password123"},
	})
	cookies := registered.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}

	crossSite := httptest.NewRequest(http.MethodPost, "/auth/api/logout", nil)
	crossSite.Header.Set("Origin", "https://evil.test")
	if code := serveStatus(router, crossSite); code != http.StatusForbidden {
		t.Fatalf("cross-site logout status = %d, want 403", code)
	}

	wrongScheme := httptest.NewRequest(http.MethodPost, "/auth/api/logout", nil)
	wrongScheme.Header.Set("Origin", "https://127.0.0.1:7273")
	if code := serveStatus(router, wrongScheme); code != http.StatusForbidden {
		t.Fatalf("wrong-scheme logout status = %d, want 403", code)
	}

	logout := httptest.NewRequest(http.MethodPost, "/auth/api/logout", nil)
	logout.Header.Set("Origin", "http://127.0.0.1:7273")
	logout.AddCookie(cookies[0])
	if code := serveStatus(router, logout); code != http.StatusSeeOther {
		t.Fatalf("logout status = %d", code)
	}

	replayed := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	replayed.AddCookie(cookies[0])
	if code := serveStatus(router, replayed); code != http.StatusUnauthorized {
		t.Fatalf("session after logout status = %d, want 401", code)
	}
}
