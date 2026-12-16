package authapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"html"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

// ErrInvalidResetToken is returned when a password reset token is unknown,
// already used, or expired.
var ErrInvalidResetToken = errors.New("invalid or expired reset token")

// PasswordResetStore is the optional Store extension used by the forgot and
// reset password handlers.
type PasswordResetStore interface {
	CreatePasswordReset(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error
	ConsumePasswordReset(ctx context.Context, tokenHash string) (User, error)
	UpdatePassword(ctx context.Context, userID string, passwordHash []byte) error
}

// PasswordResetMessage is the single payload delivered by every reset channel.
// Link is the reset page URL containing the token; Code is the same token for
// channels where the user types a code instead of opening a link. Only the
// SHA-256 hash of the token is stored by PasswordResetStore.
type PasswordResetMessage struct {
	UserID    string
	Email     string
	Username  string
	Link      string
	Code      string
	ExpiresAt time.Time
}

// PasswordResetNotifier delivers reset links and the equivalent reset code by
// email, Telegram, SMS, or a custom channel. Implementations should return an
// error so the forgot-password handler can report delivery failure.
type PasswordResetNotifier interface {
	SendPasswordReset(ctx context.Context, msg PasswordResetMessage) error
}

func (m *Module) forgetPassword(c *gin.Context) {
	email := normalizedEmail(c.PostForm("email"))
	if !validEmail(email) {
		message(c, http.StatusBadRequest, "Enter a valid email address.")
		return
	}
	if !m.limiter.allow("forget|"+c.ClientIP()+"|"+email, 5, m.LoginRateWindow) {
		message(c, http.StatusTooManyRequests, "Too many reset requests. Try again later.")
		return
	}
	store, ok := m.Database.(PasswordResetStore)
	if !ok {
		message(c, http.StatusInternalServerError, "Password reset is not configured.")
		return
	}
	devFallback := m.DevResetFallback && isLoopbackAddr(c.Request.RemoteAddr)
	if m.ResetNotifier == nil && m.SendPasswordReset == nil && !devFallback {
		log.Printf("auth-api: password reset requested but no delivery method is configured")
		message(c, http.StatusOK, "If that email exists, a reset link has been sent.")
		return
	}
	baseURL, err := m.publicBaseURL(c)
	if err != nil {
		log.Printf("auth-api: %v", err)
		message(c, http.StatusInternalServerError, "Password reset is not configured.")
		return
	}
	ctx := c.Request.Context()
	user, err := m.Database.FindUserByEmail(ctx, email)
	if err != nil {
		if !errors.Is(err, ErrUserNotFound) {
			log.Printf("auth-api: find user for password reset failed: %v", err)
		}
		// Do not reveal whether an account exists.
		message(c, http.StatusOK, "If that email exists, a reset link has been sent.")
		return
	}
	token, err := newResetToken()
	if err != nil {
		message(c, http.StatusInternalServerError, "Could not create reset link.")
		return
	}
	tokenHash := hashResetToken(token)
	expiresAt := time.Now().Add(m.ResetTokenTTL)
	if err := store.CreatePasswordReset(ctx, user.ID, tokenHash, expiresAt); err != nil {
		log.Printf("auth-api: save password reset failed: %v", err)
		message(c, http.StatusInternalServerError, "Could not create reset link.")
		return
	}
	resetURL := baseURL + m.Routes.ResetPage + "?token=" + token
	msg := PasswordResetMessage{
		UserID: user.ID, Email: user.Email, Username: user.Username,
		Link: resetURL, Code: token, ExpiresAt: expiresAt,
	}
	if m.ResetNotifier != nil {
		if err := m.ResetNotifier.SendPasswordReset(ctx, msg); err != nil {
			log.Printf("auth-api: send password reset failed: %v", err)
			message(c, http.StatusInternalServerError, "Could not send the reset code.")
			return
		}
		message(c, http.StatusOK, "If that email exists, a reset link and code have been sent.")
		return
	}
	if m.SendPasswordReset != nil {
		if err := m.SendPasswordReset(ctx, user.Email, resetURL); err != nil {
			log.Printf("auth-api: send password reset failed: %v", err)
			message(c, http.StatusInternalServerError, "Could not send reset email.")
			return
		}
		message(c, http.StatusOK, "If that email exists, a reset link has been sent.")
		return
	}
	// Local development only: the response contains the token, so this path is
	// restricted to loopback requests and an explicit DevResetFallback opt-in.
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(
		`<p role="status">Reset link ready for `+html.EscapeString(user.Email)+`.</p>`+
			`<p><a href="`+html.EscapeString(resetURL)+`">Continue to reset password</a></p>`+
			`<p>Reset code: <code>`+html.EscapeString(token)+`</code></p>`,
	))
}

func (m *Module) resetPassword(c *gin.Context) {
	token := strings.TrimSpace(c.PostForm("token"))
	if token == "" {
		token = strings.TrimSpace(c.PostForm("code"))
	}
	password := c.PostForm("password")
	confirm := c.PostForm("confirm")
	if !m.limiter.allow("reset|"+c.ClientIP(), 20, m.LoginRateWindow) {
		message(c, http.StatusTooManyRequests, "Too many reset attempts. Try again later.")
		return
	}
	if token == "" {
		message(c, http.StatusBadRequest, "Reset link is invalid or expired.")
		return
	}
	if len(password) < 8 || len(password) > 72 {
		message(c, http.StatusBadRequest, "Password must be between 8 and 72 bytes.")
		return
	}
	if confirm != "" && confirm != password {
		message(c, http.StatusBadRequest, "Passwords do not match.")
		return
	}
	store, ok := m.Database.(PasswordResetStore)
	if !ok {
		message(c, http.StatusInternalServerError, "Password reset is not configured.")
		return
	}
	ctx := c.Request.Context()
	user, err := store.ConsumePasswordReset(ctx, hashResetToken(token))
	if err != nil {
		if errors.Is(err, ErrInvalidResetToken) {
			message(c, http.StatusBadRequest, "Reset link is invalid or expired.")
			return
		}
		log.Printf("auth-api: consume password reset failed: %v", err)
		message(c, http.StatusInternalServerError, "Could not reset password.")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		message(c, http.StatusInternalServerError, "Could not reset password.")
		return
	}
	if err := store.UpdatePassword(ctx, user.ID, hash); err != nil {
		log.Printf("auth-api: update password failed: %v", err)
		message(c, http.StatusInternalServerError, "Could not reset password.")
		return
	}
	if sessions, ok := m.Database.(SessionStore); ok {
		if err := sessions.DeleteUserSessions(ctx, user.ID); err != nil {
			log.Printf("auth-api: revoke sessions after password reset failed: %v", err)
		}
	}
	redirect(c, m.Routes.LoginPage)
}

func newResetToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashResetToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// publicBaseURL returns a trusted base URL for reset and callback links.
func (m *Module) publicBaseURL(c *gin.Context) (string, error) {
	if base := strings.TrimRight(strings.TrimSpace(m.PublicBaseURL), "/"); base != "" {
		return base, nil
	}
	if !isLoopbackHost(c.Request.Host) {
		return "", errors.New("auth-api: PublicBaseURL is required for reset links")
	}
	scheme := "http"
	if c.Request.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + c.Request.Host, nil
}

func isLoopbackHost(host string) bool {
	trimmed := host
	if withoutPort, _, err := net.SplitHostPort(host); err == nil {
		trimmed = withoutPort
	}
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(trimmed, "[]"))
	return ip != nil && ip.IsLoopback()
}

func isLoopbackAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
