package authapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPasswordChecksWaitForSlot(t *testing.T) {
	for range cap(hashSlots) {
		hashSlots <- struct{}{}
	}
	done := make(chan error, 1)
	go func() { _, err := hashPassword("password1"); done <- err }()
	select {
	case <-done:
		t.Fatal("hash ran without a free slot")
	case <-time.After(100 * time.Millisecond):
	}
	for range cap(hashSlots) {
		<-hashSlots
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSignUpRefusesProviderPlaceholderEmail(t *testing.T) {
	_, router := newTestModule(t, newMemoryStore())
	body := url.Values{"email": {syntheticExternalEmail("telegram", "12345")}, "username": {"someone"}, "password": {"password1"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "/auth/api/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("code = %d", w.Code)
	}
}

func TestGoogleRefusesUnverifiedEmail(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/token" {
			w.Write([]byte(`{"access_token":"t","token_type":"Bearer"}`))
			return
		}
		w.Write([]byte(`{"id":"1","email":"a@example.com","verified_email":false}`))
	}))
	defer server.Close()
	p := NewGoogleProvider(GoogleConfig{ClientID: "c", ClientSecret: "s", TokenURL: server.URL + "/token", UserInfoURL: server.URL, HTTPClient: server.Client()})
	if _, err := p.Exchange(t.Context(), "code", "http://x.test/cb"); err == nil || !strings.Contains(err.Error(), "verified email") {
		t.Fatalf("err = %v", err)
	}
}

func TestContactEmail(t *testing.T) {
	for email, want := range map[string]string{syntheticExternalEmail("phone", "+85512345678"): "", "ann@example.com": "ann@example.com"} {
		if got := (User{Email: email}).ContactEmail(); got != want {
			t.Errorf("%s: %q", email, got)
		}
	}
}
