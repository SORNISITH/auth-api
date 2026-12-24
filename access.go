package authapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const userContextKey = "authapi.current_user"

// Authenticator [Interface]: identifies users and protects routes.
type Authenticator interface {
	CurrentUser(c *gin.Context) (User, bool)
	InjectUser() gin.HandlerFunc
	RequireAuth() gin.HandlerFunc
}

var _ Authenticator = (*Module)(nil)

// CurrentUser [Public]: resolves a valid session to its user account.
func (m *Module) CurrentUser(c *gin.Context) (User, bool) {
	if user, ok := c.Get(m); ok {
		return user.(User), true
	}
	if m.Database == nil {
		return User{}, false
	}
	claims, ok := m.sessionClaims(c)
	if !ok {
		user, ok := m.renewSession(c)
		if ok {
			c.Set(m, user)
		}
		return user, ok
	}
	if m.SessionMode == SessionJWT {
		store, ok := m.Database.(SessionStore)
		if !ok || claims.ID == "" {
			return User{}, false
		}
		session, err := store.FindSession(c.Request.Context(), claims.ID)
		if err != nil || session.UserID != claims.Subject || time.Now().After(session.ExpiresAt) {
			return User{}, false
		}
	}
	var user User
	var err error
	// Finds by ID, so a changed email keeps the session.
	if store, ok := m.Database.(interface {
		FindUserByID(context.Context, string) (User, error)
	}); ok {
		user, err = store.FindUserByID(c.Request.Context(), claims.Subject)
	} else {
		user, err = m.Database.FindUserByEmail(c.Request.Context(), claims.Email)
	}
	if err != nil || user.ID != claims.Subject || sessionVersion(user.PasswordHash) != claims.Version {
		return User{}, false
	}
	c.Set(m, user)
	return user, true
}

// setContextUser [Private]: stores the user in the Gin context.
func setContextUser(c *gin.Context, user User) {
	c.Set(userContextKey, user)
}

// CurrentUser [Public]: returns the user stored in the Gin context.
func CurrentUser(c *gin.Context) (User, bool) {
	value, ok := c.Get(userContextKey)
	if !ok {
		return User{}, false
	}
	user, ok := value.(User)
	return user, ok
}

// InjectUser [Public]: adds the signed-in user to the Gin context.
func (m *Module) InjectUser() gin.HandlerFunc {
	return func(c *gin.Context) {
		if user, ok := m.CurrentUser(c); ok {
			setContextUser(c, user)
		}
		c.Next()
	}
}

// RequireAuth [Public]: rejects anonymous requests or redirects them to login.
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
