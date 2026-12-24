package authapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestWrap(t *testing.T) {
	login := func(c *gin.Context) {
		if c.GetHeader("X-User") == "" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		setContextUser(c, User{ID: c.GetHeader("X-User")})
	}
	mux := http.NewServeMux()
	mux.Handle("/items/{id}", Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := UserFromContext(r.Context())
		_, _ = io.WriteString(w, user.ID+" "+r.PathValue("id"))
	}), login))
	mux.Handle("/teapot", Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })))
	mux.Handle("/empty", Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
	for _, c := range []struct {
		method, path, user, body string
		code                     int
	}{
		{"GET", "/items/7", "", "", 401},
		{"GET", "/items/7", "ann", "ann 7", 200},
		{"PURGE", "/items/7", "ann", "ann 7", 200},
		{"GET", "/teapot", "", "", 418},
		{"GET", "/empty", "", "", 200},
	} {
		r := httptest.NewRequest(c.method, c.path, nil)
		r.Header.Set("X-User", c.user)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != c.code || w.Body.String() != c.body {
			t.Errorf("%s %s user %q = %d %q", c.method, c.path, c.user, w.Code, w.Body)
		}
	}
}
