package authapi

import (
	"context"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
)

type requestUserKey struct{}

// Wrap [Public]: runs Gin middleware before a net/http handler, for chi, Echo or http.ServeMux.
func Wrap(next http.Handler, middleware ...gin.HandlerFunc) http.Handler {
	engine := gin.New()
	_ = engine.SetTrustedProxies(nil)
	engine.NoRoute(append(slices.Clone(middleware), func(c *gin.Context) {
		request := c.Request
		if user, ok := CurrentUser(c); ok {
			request = request.WithContext(context.WithValue(request.Context(), requestUserKey{}, user))
		}
		c.Status(http.StatusOK) // Gin starts NoRoute with 404
		next.ServeHTTP(c.Writer, request)
	})...)
	return engine
}

// UserFromContext [Public]: returns the user that Wrap stored in the request context.
func UserFromContext(ctx context.Context) (User, bool) {
	user, ok := ctx.Value(requestUserKey{}).(User)
	return user, ok
}
