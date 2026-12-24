package authapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func telegramSignedValues(botToken string, now time.Time) url.Values {
	values := url.Values{
		"id":         {"123456"},
		"first_name": {"Test"},
		"last_name":  {"User"},
		"username":   {"test_user"},
		"auth_date":  {strconv.FormatInt(now.Unix(), 10)},
	}
	secret := sha256.Sum256([]byte(botToken))
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(telegramDataCheckString(values)))
	values.Set("hash", hex.EncodeToString(mac.Sum(nil)))
	return values
}

func TestTelegramVerifyCallback(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	provider := NewTelegramProvider(TelegramConfig{
		BotToken: "123:secret", BotUsername: "test_bot", Now: func() time.Time { return now },
	})
	if err := provider.Validate(); err != nil {
		t.Fatal(err)
	}
	values := telegramSignedValues("123:secret", now)
	user, err := provider.VerifyCallback(values)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if user.Provider != "telegram" || user.Subject != "123456" || user.Username != "test_user" {
		t.Fatalf("unexpected user: %+v", user)
	}

	tampered := url.Values{}
	for k, v := range values {
		tampered[k] = append([]string(nil), v...)
	}
	tampered.Set("username", "attacker")
	if _, err := provider.VerifyCallback(tampered); err == nil {
		t.Fatal("expected tampered hash to fail")
	}

	expired := telegramSignedValues("123:secret", now.Add(-2*time.Hour))
	if _, err := provider.VerifyCallback(expired); err == nil {
		t.Fatal("expected expired auth_date to fail")
	}
}

func TestGoogleExchangeAndAuthCodeURL(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = r.ParseForm()
			if r.Form.Get("code") != "good-code" || r.Form.Get("client_secret") != "secret" {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "token-123", "token_type": "Bearer"})
		case "/userinfo/v2/me":
			if r.Header.Get("Authorization") != "Bearer token-123" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "google-sub", "email": "User@Example.com", "verified_email": true,
				"name": "Example User", "picture": "https://example.com/a.png",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	provider := NewGoogleProvider(GoogleConfig{
		ClientID: "client", ClientSecret: "secret", RedirectURL: "https://app.test/auth/callback",
		AuthURL: server.URL + "/auth", TokenURL: server.URL + "/token",
		UserInfoURL: server.URL, HTTPClient: server.Client(),
	})
	if err := provider.Validate(); err != nil {
		t.Fatal(err)
	}
	start := provider.AuthCodeURL("state-1", "")
	parsed, err := url.Parse(start)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("state") != "state-1" || parsed.Query().Get("redirect_uri") != "https://app.test/auth/callback" {
		t.Fatalf("unexpected auth url: %s", start)
	}
	user, err := provider.Exchange(context.Background(), "good-code", "")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if user.Subject != "google-sub" || user.Email != "user@example.com" || user.Provider != "google" {
		t.Fatalf("unexpected external user: %+v", user)
	}
	if _, err := provider.Exchange(context.Background(), "bad-code", ""); err == nil {
		t.Fatal("expected bad code to fail")
	}
}

type testStore struct {
	mu         sync.Mutex
	users      map[string]User
	byID       map[string]User
	identities map[string]string
	next       int
}

func newTestStore() *testStore {
	return &testStore{users: map[string]User{}, byID: map[string]User{}, identities: map[string]string{}}
}

func (s *testStore) CreateUser(_ context.Context, email, username string, hash []byte) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[email]; ok {
		return User{}, errors.New("exists")
	}
	s.next++
	u := User{ID: fmt.Sprint(s.next), Email: email, Username: username, PasswordHash: hash}
	s.users[email] = u
	s.byID[u.ID] = u
	return u, nil
}

func (s *testStore) FindUserByEmail(_ context.Context, email string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[email]
	if !ok {
		return User{}, ErrUserNotFound
	}
	return u, nil
}

func (s *testStore) FindUserByProvider(_ context.Context, provider, subject string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.identities[provider+"\x00"+subject]
	if !ok {
		return User{}, ErrIdentityNotFound
	}
	return s.byID[id], nil
}

func (s *testStore) LinkProvider(_ context.Context, userID, provider, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.identities[provider+"\x00"+subject] = userID
	return nil
}

func (s *testStore) CreateUserWithProvider(_ context.Context, email, username, provider, subject string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[email]; ok {
		return User{}, errors.New("exists")
	}
	s.next++
	u := User{ID: fmt.Sprint(s.next), Email: email, Username: username}
	s.users[email] = u
	s.byID[u.ID] = u
	s.identities[provider+"\x00"+subject] = u.ID
	return u, nil
}

func TestTelegramCallbackCreatesAndLogsInUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	now := time.Unix(1_700_000_000, 0)
	store := newTestStore()
	router := gin.New()
	module := New(Config{
		Router: router, Database: store, Prefix: "/auth",
		PublicBaseURL: "http://app.test",
		SessionKey:    []byte("0123456789abcdef0123456789abcdef"),
		Providers: []Provider{NewTelegramProvider(TelegramConfig{
			BotToken: "123:secret", BotUsername: "test_bot", Now: func() time.Time { return now },
		})},
	})
	if err := module.Init(); err != nil {
		t.Fatal(err)
	}

	values := telegramSignedValues("123:secret", now)
	callback := "/auth/api/oauth/telegram/callback?" + values.Encode()
	for i := 0; i < 2; i++ {
		start := httptest.NewRecorder()
		router.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "/auth/api/oauth/telegram", nil))
		_, rest, _ := strings.Cut(start.Body.String(), "callback?state=")
		state, _, _ := strings.Cut(rest, `"`)
		other := httptest.NewRecorder()
		router.ServeHTTP(other, httptest.NewRequest(http.MethodGet, callback+"&state="+state, nil))
		if other.Code != http.StatusBadRequest {
			t.Fatalf("link works in another browser: %d", other.Code)
		}
		req := httptest.NewRequest(http.MethodGet, callback+"&state="+state, nil)
		for _, cookie := range start.Result().Cookies() {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("callback %d status = %d body=%s", i, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Location"); got != "/auth/welcome" {
			t.Fatalf("callback %d redirect = %q", i, got)
		}
		if !strings.Contains(strings.Join(rec.Header().Values("Set-Cookie"), ";"), "auth_session=") {
			t.Fatalf("callback %d did not set session cookie", i)
		}
	}
	if len(store.users) != 1 {
		t.Fatalf("expected one account, got %d", len(store.users))
	}
}

func TestGoogleCallbackSavesUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "token-123", "token_type": "Bearer"})
		case "/userinfo/v2/me":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "google-save-sub", "email": "Saved@Example.com", "verified_email": true,
				"name": "Saved User", "picture": "https://example.com/a.png",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	store := newTestStore()
	router := gin.New()
	module := New(Config{
		Router: router, Database: store, Prefix: "/auth",
		SessionKey: []byte("0123456789abcdef0123456789abcdef"),
		Providers: []Provider{NewGoogleProvider(GoogleConfig{
			ClientID: "client", ClientSecret: "secret",
			AuthURL: server.URL + "/auth", TokenURL: server.URL + "/token",
			UserInfoURL: server.URL, HTTPClient: server.Client(),
		})},
	})
	if err := module.Init(); err != nil {
		t.Fatal(err)
	}

	startReq := httptest.NewRequest(http.MethodGet, "/auth/api/oauth/google", nil)
	startRec := httptest.NewRecorder()
	router.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusFound {
		t.Fatalf("start status = %d body=%s", startRec.Code, startRec.Body.String())
	}
	location, err := url.Parse(startRec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := location.Query().Get("state")
	if state == "" {
		t.Fatal("start did not include state")
	}
	var stateCookie *http.Cookie
	for _, cookie := range startRec.Result().Cookies() {
		if cookie.Name == oauthStateCookie {
			stateCookie = cookie
		}
	}
	if stateCookie == nil {
		t.Fatal("start did not set oauth state cookie")
	}

	callbackReq := httptest.NewRequest(http.MethodGet, "/auth/api/oauth/google/callback?code=good-code&state="+url.QueryEscape(state), nil)
	callbackReq.AddCookie(stateCookie)
	callbackRec := httptest.NewRecorder()
	router.ServeHTTP(callbackRec, callbackReq)
	if callbackRec.Code != http.StatusSeeOther {
		t.Fatalf("callback status = %d body=%s", callbackRec.Code, callbackRec.Body.String())
	}
	if callbackRec.Header().Get("Location") != "/auth/welcome" {
		t.Fatalf("callback redirect = %q", callbackRec.Header().Get("Location"))
	}
	if len(store.users) != 1 {
		t.Fatalf("expected user saved in app store, got %d", len(store.users))
	}
	saved, ok := store.users["saved@example.com"]
	if !ok || saved.Username != "Saved" {
		t.Fatalf("unexpected saved user: %+v", store.users)
	}
	if store.identities["google\x00google-save-sub"] != saved.ID {
		t.Fatalf("expected google identity linked to saved user, got %+v", store.identities)
	}
}

func TestProviderRequiresExternalStore(t *testing.T) {
	gin.SetMode(gin.TestMode)
	module := New(Config{
		Router: gin.New(), Database: minimalStore{}, SessionKey: []byte("0123456789abcdef0123456789abcdef"),
		Providers: []Provider{NewTelegramProvider(TelegramConfig{BotToken: "123:secret", BotUsername: "bot"})},
	})
	if err := module.Init(); err == nil {
		t.Fatal("expected error for store without ExternalIdentityStore")
	}
}

type minimalStore struct{}

func (minimalStore) CreateUser(context.Context, string, string, []byte) (User, error) {
	return User{}, nil
}
func (minimalStore) FindUserByEmail(context.Context, string) (User, error) {
	return User{}, ErrUserNotFound
}
