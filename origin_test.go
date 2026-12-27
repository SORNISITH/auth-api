package authapi

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSameOriginGuard(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/out", (&Module{Config: Config{PublicBaseURL: "https://shop.example.com"}}).sameOriginGuard(), func(c *gin.Context) { c.Status(204) })
	for _, one := range []struct {
		origin, site string
		code         int
	}{
		{"https://shop.example.com", "", 204},
		{"null", "same-origin", 204},
		{"null", "cross-site", 403},
		{"null", "same-site", 403},
		{"null", "", 403},
		{"https://bad.example.com", "same-origin", 403},
	} {
		q, w := httptest.NewRequest("POST", "/out", nil), httptest.NewRecorder()
		q.Header.Set("Origin", one.origin)
		q.Header.Set("Sec-Fetch-Site", one.site)
		if r.ServeHTTP(w, q); w.Code != one.code {
			t.Errorf("%+v: %d", one, w.Code)
		}
	}
}
