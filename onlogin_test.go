package authapi

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestOnLogin(t *testing.T) {
	m, router := newTestModule(t, newMemoryStore())
	var seen []string
	m.OnLogin = func(_ *gin.Context, user User) { seen = append(seen, user.Email) }
	post := func(path, password string) {
		form := url.Values{"email": {"a@example.com"}, "username": {"dara"}, "password": {password}}
		r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		router.ServeHTTP(httptest.NewRecorder(), r)
	}
	post("/auth/api/register", "long password 1")
	post("/auth/api/login", "wrong password 1")
	post("/auth/api/login", "long password 1")
	if strings.Join(seen, " ") != "a@example.com a@example.com" {
		t.Fatal(seen)
	}
}
