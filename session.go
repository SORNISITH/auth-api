package authapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// SessionMode [Public]: cookie or JWT sessions.
type SessionMode string

const (
	SessionCookie SessionMode = "cookie"
	SessionJWT    SessionMode = "jwt"
)

// ErrSessionNotFound [Public]: returned by SessionStore for unknown or expired IDs.
var ErrSessionNotFound = errors.New("session not found")

// ErrInvalidRefreshToken [Public]: returned for an unknown, expired, or reused token.
var ErrInvalidRefreshToken = errors.New("invalid or expired refresh token")

// Session [Public]: one saved session.
type Session struct {
	ID        string
	UserID    string
	ExpiresAt time.Time
}

// SessionStore [Interface]: saves JWT sessions.
type SessionStore interface {
	CreateSession(ctx context.Context, session Session) error
	FindSession(ctx context.Context, id string) (Session, error)
	DeleteSession(ctx context.Context, id string) error
	DeleteUserSessions(ctx context.Context, userID string) error
}

// RefreshSessionStore [Interface]: saves and rotates refresh tokens.
type RefreshSessionStore interface {
	CreateSessionWithRefresh(ctx context.Context, session Session, refreshTokenHash string) error
	FindRefreshSession(ctx context.Context, tokenHash string) (Session, error)
	RotateRefreshToken(ctx context.Context, oldHash, newHash string, expiresAt time.Time) (Session, error)
	RevokeRefreshToken(ctx context.Context, tokenHash string) error
}

// sessionClaims [Private]: data inside a session token.
type sessionClaims struct {
	Subject   string `json:"sub"`
	Email     string `json:"email"`
	Version   string `json:"ver"`
	ID        string `json:"jti,omitempty"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

const sessionJWTHeader = `{"alg":"HS256","typ":"JWT"}`

// setSession [Private]: creates a session and sets its cookies.
func (m *Module) setSession(c *gin.Context, user User) (string, string, time.Time, error) {
	now := time.Now()
	accessTTL := m.SessionTTL
	if m.SessionMode == SessionJWT && m.AccessTokenTTL > 0 {
		accessTTL = m.AccessTokenTTL
	}
	accessExpiresAt := now.Add(accessTTL)
	claims := sessionClaims{
		Subject:   user.ID,
		Email:     user.Email,
		Version:   sessionVersion(user.PasswordHash),
		IssuedAt:  now.Unix(),
		ExpiresAt: accessExpiresAt.Unix(),
	}
	refreshToken := ""
	if m.SessionMode == SessionJWT {
		store, ok := m.Database.(SessionStore)
		if !ok {
			return "", "", time.Time{}, errors.New("auth-api: SessionJWT requires a SessionStore")
		}
		id, err := newSessionID()
		if err != nil {
			return "", "", time.Time{}, err
		}
		claims.ID = id
		sessionExpiresAt := accessExpiresAt
		if m.RefreshTokenTTL > 0 {
			refreshToken, err = randomURLToken(32)
			if err != nil {
				return "", "", time.Time{}, err
			}
			sessionExpiresAt = now.Add(m.RefreshTokenTTL)
			refreshStore, ok := m.Database.(RefreshSessionStore)
			if !ok {
				return "", "", time.Time{}, errors.New("auth-api: refresh tokens require a RefreshSessionStore")
			}
			if err := refreshStore.CreateSessionWithRefresh(c.Request.Context(), Session{ID: id, UserID: user.ID, ExpiresAt: sessionExpiresAt}, hashRefreshToken(refreshToken)); err != nil {
				return "", "", time.Time{}, err
			}
		} else if err := store.CreateSession(c.Request.Context(), Session{ID: id, UserID: user.ID, ExpiresAt: sessionExpiresAt}); err != nil {
			return "", "", time.Time{}, err
		}
	}
	token, err := signSession(claims, m.SessionKey)
	if err != nil {
		return "", "", time.Time{}, err
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: m.CookieName, Value: token, Path: "/", Expires: accessExpiresAt,
		MaxAge: int(accessTTL.Seconds()), HttpOnly: true,
		Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
	if refreshToken != "" {
		refreshExpiresAt := now.Add(m.RefreshTokenTTL)
		http.SetCookie(c.Writer, &http.Cookie{
			Name: m.RefreshCookieName, Value: refreshToken, Path: "/", Expires: refreshExpiresAt,
			MaxAge: int(m.RefreshTokenTTL.Seconds()), HttpOnly: true,
			Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode,
		})
	}
	return token, refreshToken, accessExpiresAt, nil
}

// hashRefreshToken [Private]: hashes a refresh token.
func hashRefreshToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// refresh [Route]: POST /api/refresh
func (m *Module) refresh(c *gin.Context) {
	store, ok := m.Database.(RefreshSessionStore)
	if !ok {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "refresh is not configured"})
		return
	}
	var request struct {
		RefreshToken string `json:"refresh_token"`
	}
	token := strings.TrimSpace(c.GetHeader("X-Refresh-Token"))
	if token == "" {
		token = strings.TrimSpace(c.PostForm("refresh_token"))
	}
	if token == "" && c.Request.ContentLength != 0 {
		_ = c.ShouldBindJSON(&request)
		token = strings.TrimSpace(request.RefreshToken)
	}
	if token == "" {
		if cookie, err := c.Request.Cookie(m.RefreshCookieName); err == nil {
			token = cookie.Value
		}
	}
	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "refresh token required"})
		return
	}
	oldHash := hashRefreshToken(token)
	session, err := store.FindRefreshSession(c.Request.Context(), oldHash)
	if err != nil {
		if !m.limiter.allow("refresh|"+c.ClientIP(), m.LoginRateLimit*2, m.LoginRateWindow) {
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many refresh attempts"})
			return
		}
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired refresh token"})
		return
	}
	userStore, ok := m.Database.(interface {
		FindUserByID(context.Context, string) (User, error)
	})
	if !ok {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "user lookup is not configured"})
		return
	}
	user, err := userStore.FindUserByID(c.Request.Context(), session.UserID)
	if err != nil || user.ID != session.UserID {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired refresh token"})
		return
	}
	newRefreshToken, err := randomURLToken(32)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not refresh session"})
		return
	}
	refreshExpiresAt := time.Now().Add(m.RefreshTokenTTL)
	session, err = store.RotateRefreshToken(c.Request.Context(), oldHash, hashRefreshToken(newRefreshToken), refreshExpiresAt)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired refresh token"})
		return
	}
	accessToken, accessExpiresAt, err := m.setAccessToken(c, user, session.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not refresh session"})
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: m.RefreshCookieName, Value: newRefreshToken, Path: "/", Expires: refreshExpiresAt,
		MaxAge: int(m.RefreshTokenTTL.Seconds()), HttpOnly: true,
		Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
	c.JSON(http.StatusOK, gin.H{
		"access_token": accessToken, "refresh_token": newRefreshToken,
		"token_type": "Bearer", "expires_at": accessExpiresAt.UTC(),
		"expires_in": int(m.AccessTokenTTL.Seconds()), "refresh_expires_at": session.ExpiresAt.UTC(),
	})
}

// setAccessToken [Private]: sets a new access token cookie for a saved session.
func (m *Module) setAccessToken(c *gin.Context, user User, sessionID string) (string, time.Time, error) {
	now := time.Now()
	expiresAt := now.Add(m.AccessTokenTTL)
	token, err := signSession(sessionClaims{
		Subject: user.ID, Email: user.Email, Version: sessionVersion(user.PasswordHash),
		ID: sessionID, IssuedAt: now.Unix(), ExpiresAt: expiresAt.Unix(),
	}, m.SessionKey)
	if err != nil {
		return "", time.Time{}, err
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: m.CookieName, Value: token, Path: "/", Expires: expiresAt,
		MaxAge: int(m.AccessTokenTTL.Seconds()), HttpOnly: true,
		Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
	return token, expiresAt, nil
}

// renewSession [Private]: signs a browser in with its refresh cookie when the access token is gone.
func (m *Module) renewSession(c *gin.Context) (User, bool) {
	if m.SessionMode != SessionJWT || m.RefreshTokenTTL <= 0 || c.GetHeader("Authorization") != "" {
		return User{}, false
	}
	cookie, err := c.Request.Cookie(m.RefreshCookieName)
	if err != nil || cookie.Value == "" {
		return User{}, false
	}
	sessions, ok := m.Database.(RefreshSessionStore)
	if !ok {
		return User{}, false
	}
	users, ok := m.Database.(interface {
		FindUserByID(context.Context, string) (User, error)
	})
	if !ok {
		return User{}, false
	}
	// Keeps the refresh token, so requests at the same time all work.
	session, err := sessions.FindRefreshSession(c.Request.Context(), hashRefreshToken(cookie.Value))
	if err != nil {
		return User{}, false
	}
	user, err := users.FindUserByID(c.Request.Context(), session.UserID)
	if err != nil || user.ID != session.UserID {
		return User{}, false
	}
	if _, _, err := m.setAccessToken(c, user, session.ID); err != nil {
		m.Logger.Error("auth-api: renew session failed", "error", err)
		return User{}, false
	}
	return user, true
}

// sessionClaims [Private]: reads the session token from the header or cookie.
func (m *Module) sessionClaims(c *gin.Context) (sessionClaims, bool) {
	token := ""
	if header := strings.TrimSpace(c.GetHeader("Authorization")); strings.HasPrefix(header, "Bearer ") {
		token = strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	}
	if token == "" {
		cookie, err := c.Request.Cookie(m.CookieName)
		if err != nil {
			return sessionClaims{}, false
		}
		token = cookie.Value
	}
	claims, ok := decodeSession(token, m.SessionKey)
	for _, key := range m.OldSessionKeys {
		if ok {
			break
		}
		claims, ok = decodeSession(token, key)
	}
	return claims, ok
}

// signSession [Private]: signs session data into a token.
func signSession(claims sessionClaims, key []byte) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(sessionJWTHeader)) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(unsigned))
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// decodeSession [Private]: checks a token and returns its data.
func decodeSession(token string, key []byte) (sessionClaims, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return sessionClaims{}, false
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return sessionClaims{}, false
	}
	var algorithm struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(header, &algorithm); err != nil || algorithm.Alg != "HS256" {
		return sessionClaims{}, false
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return sessionClaims{}, false
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return sessionClaims{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return sessionClaims{}, false
	}
	var claims sessionClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return sessionClaims{}, false
	}
	if claims.Subject == "" || time.Now().Unix() >= claims.ExpiresAt {
		return sessionClaims{}, false
	}
	return claims, true
}

// SessionUser [Public]: reads the user from a cookie session without the database.
func SessionUser(c *gin.Context, cookieName string, key []byte) (id, email string, ok bool) {
	if len(key) < 32 {
		return "", "", false
	}
	token := ""
	if header := strings.TrimSpace(c.GetHeader("Authorization")); strings.HasPrefix(header, "Bearer ") {
		token = strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	}
	if token == "" {
		cookie, err := c.Request.Cookie(cookieName)
		if err != nil {
			return "", "", false
		}
		token = cookie.Value
	}
	claims, ok := decodeSession(token, key)
	if !ok || claims.ID != "" {
		return "", "", false
	}
	return claims.Subject, claims.Email, true
}

// sessionVersion [Private]: returns a short hash of the password hash.
func sessionVersion(passwordHash []byte) string {
	sum := sha256.Sum256(passwordHash)
	return hex.EncodeToString(sum[:8])
}

// SessionSelfTest [Public]: checks that the configured key signs and verifies tokens.
func (m *Module) SessionSelfTest() error {
	if len(m.SessionKey) < 32 {
		return errors.New("auth-api: SessionKey must be at least 32 bytes")
	}
	now := time.Now()
	claims := sessionClaims{
		Subject: "self-test", Email: "self-test@example.com", Version: "self-test",
		ID: "self-test", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(),
	}
	token, err := signSession(claims, m.SessionKey)
	if err != nil {
		return err
	}
	decoded, ok := decodeSession(token, m.SessionKey)
	if !ok || decoded.Subject != claims.Subject || decoded.ID != claims.ID {
		return errors.New("auth-api: session token did not verify with its own key")
	}
	foreign := append([]byte(nil), m.SessionKey...)
	foreign[0] ^= 0xff
	if _, ok := decodeSession(token, foreign); ok {
		return errors.New("auth-api: session token verified with a different key")
	}
	return nil
}

// newSessionID [Private]: returns a random session ID.
func newSessionID() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
