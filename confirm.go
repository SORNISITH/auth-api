package authapi

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	confirmTTL   = 24 * time.Hour
	noSignUp     = "You have no account here. Ask us for one."
	confirmReply = "Check your email and open the link to finish. No email? You may already have an account: sign in or reset the password."
)

// EmailConfirmMessage [Public]: confirm link for one email address.
type EmailConfirmMessage struct {
	Email     string
	Username  string
	Link      string
	Change    bool // true: new address of an account, false: sign-up
	ExpiresAt time.Time
}

// EmailConfirmNotifier [Interface]: sends the confirm link.
type EmailConfirmNotifier interface {
	SendEmailConfirm(ctx context.Context, msg EmailConfirmMessage) error
}

// confirmation [Private]: encrypted content of a confirm link.
type confirmation struct {
	Email     string `json:"e"`
	Username  string `json:"n,omitempty"`
	Hash      []byte `json:"h,omitempty"` // sign-up only
	UserID    string `json:"u,omitempty"` // email change only
	OldEmail  string `json:"o,omitempty"` // email change only
	ExpiresAt int64  `json:"x"`
}

// linkCipher [Private]: returns the cipher for one purpose.
func linkCipher(sessionKey []byte, purpose string) (cipher.AEAD, error) {
	mac := hmac.New(sha256.New, sessionKey)
	mac.Write([]byte("auth-api " + purpose))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// seal [Private]: encrypts a value into a token.
func (m *Module) seal(purpose string, value any) (string, error) {
	aead, err := linkCipher(m.SessionKey, purpose)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nil, plain, nil)), nil
}

// open [Private]: decrypts a token, false when it is wrong.
func (m *Module) open(purpose, token string, value any) bool {
	sealed, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return false
	}
	for _, key := range append([][]byte{m.SessionKey}, m.OldSessionKeys...) {
		aead, err := linkCipher(key, purpose)
		if err != nil {
			continue
		}
		if plain, err := aead.Open(nil, nil, sealed, nil); err == nil {
			return json.Unmarshal(plain, value) == nil
		}
	}
	return false
}

// sendConfirmation [Private]: sends a confirm link in the background, with the same reply for every email.
func (m *Module) sendConfirmation(c *gin.Context, data confirmation) {
	if !m.limiter.allow("confirm-email|"+data.Email, 5, m.LoginRateWindow) {
		message(c, http.StatusTooManyRequests, "Too many attempts. Try again later.")
		return
	}
	baseURL, err := m.publicBaseURL(c)
	expiresAt := time.Now().Add(confirmTTL)
	data.ExpiresAt = expiresAt.Unix()
	token := ""
	if err == nil {
		token, err = m.seal("confirm link", data)
	}
	if err != nil {
		m.Logger.Error("auth-api: create confirm link failed", "error", err)
		message(c, http.StatusInternalServerError, "Could not create the confirm link.")
		return
	}
	link := url.Values{"token": {token}}
	if data.UserID != "" {
		link.Set("change", "1")
	}
	msg := EmailConfirmMessage{Email: data.Email, Username: data.Username, Change: data.UserID != "", ExpiresAt: expiresAt,
		Link: baseURL + m.Routes.ConfirmPage + "?" + link.Encode()}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), time.Minute)
	m.sending.Go(func() {
		defer cancel()
		// Logs a panic from a custom notifier.
		defer func() {
			if p := recover(); p != nil {
				m.Logger.Error("auth-api: send confirm link panicked", "error", p)
			}
		}()
		_, err := m.Database.FindUserByEmail(ctx, data.Email)
		if err == nil {
			return // already used, the reply does not tell it
		}
		if errors.Is(err, ErrUserNotFound) {
			err = m.ConfirmNotifier.SendEmailConfirm(ctx, msg)
		}
		if err != nil {
			m.Logger.Error("auth-api: send confirm link failed", "error", err)
		}
	})
	message(c, http.StatusOK, confirmReply)
}

// confirmEmail [Route]: POST /api/confirm
func (m *Module) confirmEmail(c *gin.Context) {
	if !m.limiter.allow("confirm|"+c.ClientIP(), 20, m.LoginRateWindow) {
		message(c, http.StatusTooManyRequests, "Too many attempts. Try again later.")
		return
	}
	var data confirmation
	if !m.open("confirm link", c.PostForm("token"), &data) || time.Now().Unix() >= data.ExpiresAt || m.isAdmin(data.Email) {
		message(c, http.StatusBadRequest, "The link is invalid or expired. Please start again.")
		return
	}
	if data.UserID != "" {
		user, ok := m.CurrentUser(c)
		if !ok || user.ID != data.UserID {
			message(c, http.StatusUnauthorized, "Sign in to your account in this browser, then open the link again.")
			return
		}
		if user.Email != data.OldEmail {
			message(c, http.StatusBadRequest, "The link was already used.")
			return
		}
		m.saveEmail(c, user, data.Email)
		return
	}
	// A link from before the sign-up was closed.
	if m.NoSignUp {
		message(c, http.StatusForbidden, noSignUp)
		return
	}
	// Asks for the password, so an account made by someone else is never opened for them.
	password := c.PostForm("password")
	matches := false
	if len(password) <= maxPasswordLength {
		matches, _ = verifyPassword(data.Hash, password)
	}
	if !matches {
		message(c, http.StatusUnauthorized, "Password is incorrect. Use the password from your sign-up.")
		return
	}
	m.createAccount(c, data.Email, data.Username, data.Hash)
}
