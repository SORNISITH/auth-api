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

// SessionMode selects how sessions are stored. The default cookie mode is a
// stateless HMAC-signed cookie. JWT mode signs a JWT and keeps its ID in a
// SessionStore so sessions can be listed and revoked.
type SessionMode string

const (
	SessionCookie SessionMode = "cookie"
	SessionJWT    SessionMode = "jwt"
)

// ErrSessionNotFound is returned by SessionStore for unknown or expired IDs.
var ErrSessionNotFound = errors.New("session not found")

// Session is the revocable record stored by a SessionStore in JWT mode. Only
// the random session ID is persisted; the signed token stays with the client.
type Session struct {
	ID        string
	UserID    string
	ExpiresAt time.Time
}

// SessionStore is the optional database extension used by SessionJWT mode.
type SessionStore interface {
	CreateSession(ctx context.Context, session Session) error
	FindSession(ctx context.Context, id string) (Session, error)
	DeleteSession(ctx context.Context, id string) error
	DeleteUserSessions(ctx context.Context, userID string) error
}

type sessionClaims struct {
	Subject   string `json:"sub"`
	Email     string `json:"email"`
	Version   string `json:"ver"`
	ID        string `json:"jti,omitempty"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

const sessionJWTHeader = `{"alg":"HS256","typ":"JWT"}`

func (m *Module) setSession(c *gin.Context, user User) (string, time.Time, error) {
	now := time.Now()
	expiresAt := now.Add(m.SessionTTL)
	claims := sessionClaims{
		Subject:   user.ID,
		Email:     user.Email,
		Version:   sessionVersion(user.PasswordHash),
		IssuedAt:  now.Unix(),
		ExpiresAt: expiresAt.Unix(),
	}
	if m.SessionMode == SessionJWT {
		store, ok := m.Database.(SessionStore)
		if !ok {
			return "", time.Time{}, errors.New("auth-api: SessionJWT requires a SessionStore")
		}
		id, err := newSessionID()
		if err != nil {
			return "", time.Time{}, err
		}
		claims.ID = id
		if err := store.CreateSession(c.Request.Context(), Session{ID: id, UserID: user.ID, ExpiresAt: expiresAt}); err != nil {
			return "", time.Time{}, err
		}
	}
	token, err := signSession(claims, m.SessionKey)
	if err != nil {
		return "", time.Time{}, err
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: m.CookieName, Value: token, Path: "/", Expires: expiresAt,
		MaxAge: int(m.SessionTTL.Seconds()), HttpOnly: true,
		Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
	return token, expiresAt, nil
}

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
	return decodeSession(token, m.SessionKey)
}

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

// SessionUser verifies a stateless token; use Module.CurrentUser for revocable sessions.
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

// sessionVersion ties sessions to the current password hash.
func sessionVersion(passwordHash []byte) string {
	sum := sha256.Sum256(passwordHash)
	return hex.EncodeToString(sum[:8])
}

// SessionSelfTest checks that the configured key signs and verifies tokens.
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

func newSessionID() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
