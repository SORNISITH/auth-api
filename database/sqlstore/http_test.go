package sqlstore

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/gin-gonic/gin"
)

func httpModule(t *testing.T, accessTTL time.Duration) (*gin.Engine, *authapi.Module) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	store := New(Config{DSN: filepath.Join(t.TempDir(), "http.db")})
	module := authapi.New(authapi.Config{
		Router: router, Database: store, SessionKey: []byte(strings.Repeat("k", 32)),
		SessionMode: authapi.SessionJWT, AccessTokenTTL: accessTTL,
	})
	if err := module.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	router.GET("/account", module.RequireAuth(), func(c *gin.Context) { c.Status(http.StatusOK) })
	return router, module
}

func request(router *gin.Engine, method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

func TestBrowserSessionIsRenewed(t *testing.T) {
	router, _ := httpModule(t, time.Second)
	cookies := request(router, "POST", "/api/register", "email=a@example.com&username=ann&password=password1").Result().Cookies()
	time.Sleep(1100 * time.Millisecond)
	for i := range 2 { // two requests with the same old cookies
		w := request(router, "GET", "/account", "", cookies...)
		if w.Code != http.StatusOK || len(w.Result().Cookies()) != 1 {
			t.Fatalf("request %d after the access time = %d, cookies %v", i, w.Code, w.Result().Cookies())
		}
		if renewed := request(router, "GET", "/account", "", w.Result().Cookies()...); renewed.Code != http.StatusOK {
			t.Fatalf("new access cookie = %d", renewed.Code)
		}
	}
	if w := request(router, "GET", "/account", "", cookies[0]); w.Code == http.StatusOK {
		t.Fatal("expired access cookie works alone")
	}
	request(router, "POST", "/api/logout", "", cookies...)
	if w := request(router, "GET", "/account", "", cookies...); w.Code == http.StatusOK {
		t.Fatal("signed in after logout")
	}
}

func TestRefreshLimitCountsOnlyFailures(t *testing.T) {
	router, module := httpModule(t, 0)
	for i := range 25 {
		email := fmt.Sprintf("u%d@example.com", i)
		if _, err := module.AdminCreateUser(context.Background(), email, "user", "password1"); err != nil {
			t.Fatal(err)
		}
		cookies := request(router, "POST", "/api/login", "email="+email+"&password=password1").Result().Cookies()
		if w := request(router, "POST", "/api/refresh", "", cookies...); w.Code != http.StatusOK {
			t.Fatalf("refresh %d = %d", i, w.Code)
		}
	}
	for i := range 21 {
		want := http.StatusUnauthorized
		if i == 20 {
			want = http.StatusTooManyRequests
		}
		if w := request(router, "POST", "/api/refresh", "refresh_token=wrong"); w.Code != want {
			t.Fatalf("wrong token %d = %d, want %d", i, w.Code, want)
		}
	}
}

func TestLongEmailIsNotKept(t *testing.T) {
	router, module := httpModule(t, 0)
	heap := func() uint64 {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	before := heap()
	for i := range 10 {
		if w := request(router, "POST", "/api/login", fmt.Sprintf("email=%d%s&password=password1", i, strings.Repeat("a", 1<<20))); w.Code != http.StatusUnauthorized {
			t.Fatalf("long email = %d", w.Code)
		}
	}
	if after := heap(); after > before+5<<20 {
		t.Fatalf("memory grew by %d MB", (after-before)>>20)
	}
	runtime.KeepAlive(module)
}
