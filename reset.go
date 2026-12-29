package authapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"html"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// ErrInvalidResetToken [Public]: reset token is unknown, used or expired.
var ErrInvalidResetToken = errors.New("invalid or expired reset token")

// PasswordResetStore [Interface]: saves and uses reset tokens.
type PasswordResetStore interface {
	CreatePasswordReset(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error
	ConsumePasswordReset(ctx context.Context, tokenHash string) (User, error)
	UpdatePassword(ctx context.Context, userID string, passwordHash []byte) error
}

// PasswordResetMessage [Public]: reset link and code for one user.
type PasswordResetMessage struct {
	UserID    string
	Email     string
	Username  string
	Link      string
	Code      string
	ExpiresAt time.Time
}

// PasswordResetNotifier [Interface]: sends the reset link and code.
type PasswordResetNotifier interface {
	SendPasswordReset(ctx context.Context, msg PasswordResetMessage) error
}

// forgetPassword [Route]: POST /api/forget
func (m *Module) forgetPassword(c *gin.Context) {
	email := normalizedEmail(c.PostForm("email"))
	if !validEmail(email) {
		message(c, http.StatusBadRequest, "Enter a valid email address.")
		return
	}
	if !m.limiter.allow("forget-ip|"+c.ClientIP(), 50, m.LoginRateWindow) || !m.limiter.allow("forget|"+c.ClientIP()+"|"+email, 5, m.LoginRateWindow) {
		message(c, http.StatusTooManyRequests, "Too many reset requests. Try again later.")
		return
	}
	store, ok := m.Database.(PasswordResetStore)
	if !ok {
		message(c, http.StatusInternalServerError, "Password reset is not configured.")
		return
	}
	devFallback := m.DevResetFallback && IsLocalRequest(c.Request)
	if m.ResetNotifier == nil && !devFallback {
		m.Logger.Warn("auth-api: password reset requested but no delivery method is configured")
		message(c, http.StatusOK, "If that email exists, a reset link has been sent.")
		return
	}
	baseURL, err := m.publicBaseURL(c)
	if err != nil {
		m.Logger.Error("auth-api: public base URL", "error", err)
		message(c, http.StatusInternalServerError, "Password reset is not configured.")
		return
	}
	if m.ResetNotifier != nil {
		// Sends in the background with the same reply for every email.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), time.Minute)
		m.sending.Go(func() {
			defer cancel()
			m.deliverReset(ctx, store, email, baseURL)
		})
		linkSent(c)
		return
	}
	// Shows the reset link in the reply: local requests with DevResetFallback only.
	msg, err := m.createReset(c.Request.Context(), store, email, baseURL, m.ResetTokenTTL)
	if errors.Is(err, ErrUserNotFound) {
		linkSent(c)
		return
	}
	if err != nil {
		m.Logger.Error("auth-api: create password reset failed", "error", err)
		message(c, http.StatusInternalServerError, "Could not create reset link.")
		return
	}
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(
		`<p role="status">Reset link ready for `+html.EscapeString(msg.Email)+`.</p>`+
			`<p><a href="`+html.EscapeString(msg.Link)+`">Continue to reset password</a></p>`+
			`<p>Reset code: <code>`+html.EscapeString(msg.Code)+`</code></p>`,
	))
}

// linkSent [Private]: the same words for every email, so nobody learns who has an account.
func linkSent(c *gin.Context) {
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(`<p role="status"><strong>Link sent!</strong> Waiting for you to open it.</p>`+
		`<p>Open the link in your email to set a new password. Nothing there? Look in spam, or check that this is the email of your account.</p>`))
}

// Close [Public]: waits for reset messages that are still being sent.
func (m *Module) Close(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		m.sending.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// createReset [Private]: saves a reset token and builds its message.
func (m *Module) createReset(ctx context.Context, store PasswordResetStore, email, baseURL string, lifetime time.Duration) (PasswordResetMessage, error) {
	user, err := m.Database.FindUserByEmail(ctx, email)
	if err != nil {
		return PasswordResetMessage{}, err
	}
	token, err := newResetToken()
	if err != nil {
		return PasswordResetMessage{}, err
	}
	expiresAt := time.Now().Add(lifetime)
	if err := store.CreatePasswordReset(ctx, user.ID, hashResetToken(token), expiresAt); err != nil {
		return PasswordResetMessage{}, err
	}
	return PasswordResetMessage{
		UserID: user.ID, Email: user.Email, Username: user.Username,
		Link: baseURL + m.Routes.ResetPage + "?token=" + token, Code: token, ExpiresAt: expiresAt,
	}, nil
}

// deliverReset [Private]: creates and sends a reset message, and logs errors.
func (m *Module) deliverReset(ctx context.Context, store PasswordResetStore, email, baseURL string) {
	// Logs a panic from a custom notifier.
	defer func() {
		if p := recover(); p != nil {
			m.Logger.Error("auth-api: send password reset panicked", "error", p)
		}
	}()
	msg, err := m.createReset(ctx, store, email, baseURL, m.ResetTokenTTL)
	if errors.Is(err, ErrUserNotFound) {
		return
	}
	if err == nil {
		err = m.ResetNotifier.SendPasswordReset(ctx, msg)
	}
	if err != nil {
		m.Logger.Error("auth-api: send password reset failed", "error", err)
	}
}

// resetPassword [Route]: POST /api/reset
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
	if len(password) < 8 || len(password) > maxPasswordLength {
		message(c, http.StatusBadRequest, "Password must be between 8 and 1024 bytes.")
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
	// Finishes when the visitor closes the page, so old sessions are always deleted.
	ctx := context.WithoutCancel(c.Request.Context())
	hash, err := hashPassword(password)
	if err != nil {
		message(c, http.StatusInternalServerError, "Could not reset password.")
		return
	}
	var user User
	atomic, isAtomic := store.(interface {
		ResetPassword(ctx context.Context, tokenHash string, passwordHash []byte) (User, error)
	})
	if isAtomic {
		user, err = atomic.ResetPassword(ctx, hashResetToken(token), hash)
	} else {
		user, err = store.ConsumePasswordReset(ctx, hashResetToken(token))
	}
	if err != nil {
		if errors.Is(err, ErrInvalidResetToken) {
			message(c, http.StatusBadRequest, "Reset link is invalid or expired.")
			return
		}
		m.Logger.Error("auth-api: reset password failed", "error", err)
		message(c, http.StatusInternalServerError, "Could not reset password.")
		return
	}
	if !isAtomic {
		if err := store.UpdatePassword(ctx, user.ID, hash); err != nil {
			m.Logger.Error("auth-api: update password failed", "error", err)
			message(c, http.StatusInternalServerError, "Could not reset password.")
			return
		}
	}
	if err := m.forgetPasskeys(ctx, user.ID); err != nil {
		m.Logger.Error("auth-api: delete passkeys after password reset failed", "error", err)
		message(c, http.StatusInternalServerError, "The password is changed, but old passkeys still work. Sign in and remove them on your account page.")
		return
	}
	if sessions, ok := m.Database.(SessionStore); ok {
		if err := sessions.DeleteUserSessions(ctx, user.ID); err != nil {
			m.Logger.Error("auth-api: revoke sessions after password reset failed", "error", err)
		}
	}
	redirect(c, m.Routes.LoginPage)
}

// newResetToken [Private]: returns a random reset token.
func newResetToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// hashResetToken [Private]: hashes a reset token.
func hashResetToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// publicBaseURL [Private]: returns the base URL for reset and callback links.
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

// isLoopbackHost [Private]: reports whether the host is this machine.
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

// IsLocalRequest [Public]: reports whether a request comes directly from this machine.
func IsLocalRequest(r *http.Request) bool {
	for _, name := range []string{"X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP"} {
		if r.Header.Get(name) != "" {
			return false
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
