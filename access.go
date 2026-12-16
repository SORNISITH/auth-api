package authapi

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

const userContextKey = "authapi.current_user"

// Authenticator is the small interface other modules can depend on to read the
// signed-in user or protect their own routes without importing internals.
type Authenticator interface {
	CurrentUser(c *gin.Context) (User, bool)
	InjectUser() gin.HandlerFunc
	RequireAuth() gin.HandlerFunc
}

var _ Authenticator = (*Module)(nil)

// CurrentUser resolves the signed session cookie into the stored User.
func (m *Module) CurrentUser(c *gin.Context) (User, bool) {
	id, email, ok := SessionUser(c, m.CookieName, m.SessionKey)
	if !ok || m.Database == nil {
		return User{}, false
	}
	user, err := m.Database.FindUserByEmail(c.Request.Context(), email)
	if err != nil || user.ID != id {
		return User{}, false
	}
	return user, true
}

func setContextUser(c *gin.Context, user User) {
	c.Set(userContextKey, user)
}

// CurrentUser returns the User injected by Module.InjectUser or RequireAuth.
// Other modules can call this from their own handlers.
func CurrentUser(c *gin.Context) (User, bool) {
	value, ok := c.Get(userContextKey)
	if !ok {
		return User{}, false
	}
	user, ok := value.(User)
	return user, ok
}

// InjectUser attaches the current user to the Gin context when signed in and
// continues the request chain. Use CurrentUser(c) in downstream handlers.
func (m *Module) InjectUser() gin.HandlerFunc {
	return func(c *gin.Context) {
		if user, ok := m.CurrentUser(c); ok {
			setContextUser(c, user)
		}
		c.Next()
	}
}

// RequireAuth blocks unauthenticated requests. API callers receive 401 JSON;
// browser requests are redirected to the configured login page.
func (m *Module) RequireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := m.CurrentUser(c)
		if !ok {
			if strings.HasPrefix(c.Request.URL.Path, "/api/") || strings.Contains(c.GetHeader("Accept"), "application/json") {
				c.JSON(http.StatusUnauthorized, gin.H{"authenticated": false})
			} else {
				c.Redirect(http.StatusSeeOther, m.Routes.LoginPage)
			}
			c.Abort()
			return
		}
		setContextUser(c, user)
		c.Next()
	}
}
