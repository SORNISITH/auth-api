package authapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	passkeyCookie = "auth_passkey"
	passkeyTTL    = 5 * time.Minute
	maxPasskeys   = 10
)

// Passkey [Public]: one saved passkey of a user.
type Passkey struct {
	ID        string // SHA-256 of the credential ID
	UserID    string
	Name      string
	Data      []byte // public key and counter as JSON
	CreatedAt time.Time
}

// PasskeyStore [Interface]: store methods for passkeys.
type PasskeyStore interface {
	CreatePasskey(ctx context.Context, passkey Passkey) error
	ListPasskeys(ctx context.Context, userID string) ([]Passkey, error)
	UpdatePasskey(ctx context.Context, id string, data []byte) error
	DeletePasskey(ctx context.Context, userID, id string) error
	DeleteUserPasskeys(ctx context.Context, userID string) error
	// UsePasskeyChallenge: false when the challenge was already used.
	UsePasskeyChallenge(ctx context.Context, id string, expiresAt time.Time) (bool, error)
}

// passkeyUser [Private]: a user with passkeys for the webauthn library.
type passkeyUser struct {
	User
	credentials []webauthn.Credential
}

// WebAuthnID [Public]: returns the user ID.
func (u passkeyUser) WebAuthnID() []byte { return []byte(u.ID) }

// WebAuthnName [Public]: returns the email.
func (u passkeyUser) WebAuthnName() string { return u.Email }

// WebAuthnDisplayName [Public]: returns the username.
func (u passkeyUser) WebAuthnDisplayName() string { return u.Username }

// WebAuthnCredentials [Public]: returns the passkeys.
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// passkeyStart [Private]: encrypted cookie between the start and finish request.
type passkeyStart struct {
	Session webauthn.SessionData
	Name    string
}

// initPasskeys [Private]: checks the settings for passkeys.
func (m *Module) initPasskeys() error {
	if !m.EnableAccount {
		return errors.New("auth-api: EnablePasskeys needs EnableAccount, users add passkeys on the account page")
	}
	if _, ok := m.Database.(PasskeyStore); !ok {
		return errors.New("auth-api: EnablePasskeys requires a PasskeyStore")
	}
	base, err := url.Parse(strings.TrimSpace(m.PublicBaseURL))
	host := ""
	if err == nil {
		host = strings.ToLower(base.Hostname())
	}
	local := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if host == "" || net.ParseIP(host) != nil || base.Scheme != "https" && !local {
		return fmt.Errorf("auth-api: EnablePasskeys needs PublicBaseURL like https://example.com or http://localhost:8080 (got %q)", m.PublicBaseURL)
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyTTL, TimeoutUVD: passkeyTTL}
	m.passkeys, err = webauthn.New(&webauthn.Config{
		RPID: host, RPDisplayName: host, RPOrigins: []string{base.Scheme + "://" + base.Host},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			RequireResidentKey: protocol.ResidentKeyRequired(), ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		return fmt.Errorf("auth-api: passkeys: %w", err)
	}
	return nil
}

// passkeyID [Private]: returns the store ID of a credential.
func passkeyID(credentialID []byte) string {
	sum := sha256.Sum256(credentialID)
	return hex.EncodeToString(sum[:])
}

// withPasskeys [Private]: loads the passkeys of a user.
func (m *Module) withPasskeys(ctx context.Context, user User) (passkeyUser, error) {
	saved, err := m.Database.(PasskeyStore).ListPasskeys(ctx, user.ID)
	if err != nil {
		return passkeyUser{}, err
	}
	out := passkeyUser{User: user, credentials: make([]webauthn.Credential, len(saved))}
	for i, passkey := range saved {
		if err := json.Unmarshal(passkey.Data, &out.credentials[i]); err != nil {
			return passkeyUser{}, err
		}
	}
	return out, nil
}

// beginPasskey [Private]: saves the start data in a cookie and sends the browser options.
func (m *Module) beginPasskey(c *gin.Context, start passkeyStart, options any) {
	value, err := m.seal("passkey", start)
	if err != nil {
		m.passkeyFailed(c, "start", err)
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{Name: passkeyCookie, Value: value, Path: "/", MaxAge: int(passkeyTTL.Seconds()), HttpOnly: true, Secure: m.CookieSecure, SameSite: http.SameSiteStrictMode})
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, options)
}

// startedPasskey [Private]: reads and removes the start cookie.
func (m *Module) startedPasskey(c *gin.Context) (passkeyStart, bool) {
	var start passkeyStart
	cookie, err := c.Request.Cookie(passkeyCookie)
	if err != nil || !m.open("passkey", cookie.Value, &start) || start.Session.Challenge == "" {
		message(c, http.StatusBadRequest, "This took too long. Please try again.")
		return start, false
	}
	http.SetCookie(c.Writer, &http.Cookie{Name: passkeyCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: m.CookieSecure, SameSite: http.SameSiteStrictMode})
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	return start, true
}

// useChallenge [Private]: lets every challenge work once.
func (m *Module) useChallenge(c *gin.Context, session webauthn.SessionData) bool {
	fresh, err := m.Database.(PasskeyStore).UsePasskeyChallenge(c.Request.Context(), passkeyID([]byte(session.Challenge)), session.Expires)
	if err != nil {
		m.passkeyFailed(c, "save challenge", err)
		return false
	}
	if !fresh {
		message(c, http.StatusBadRequest, "This was already used. Please try again.")
	}
	return fresh
}

// passkeyFailed [Private]: logs an error and answers 500.
func (m *Module) passkeyFailed(c *gin.Context, action string, err error) {
	m.Logger.Error("auth-api: passkey "+action+" failed", "error", err)
	message(c, http.StatusInternalServerError, "Could not use the passkey. Please try again.")
}

// startPasskeyLogin [Route]: POST /api/passkey/start
func (m *Module) startPasskeyLogin(c *gin.Context) {
	if !m.limiter.allow("passkey|"+c.ClientIP(), 50, m.LoginRateWindow) {
		message(c, http.StatusTooManyRequests, "Too many attempts. Try again later.")
		return
	}
	options, session, err := m.passkeys.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		m.passkeyFailed(c, "start", err)
		return
	}
	m.beginPasskey(c, passkeyStart{Session: *session}, options)
}

// finishPasskeyLogin [Route]: POST /api/passkey/finish
func (m *Module) finishPasskeyLogin(c *gin.Context) {
	if !m.limiter.allow("passkey-finish|"+c.ClientIP(), 50, m.LoginRateWindow) {
		message(c, http.StatusTooManyRequests, "Too many attempts. Try again later.")
		return
	}
	start, ok := m.startedPasskey(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	var storeErr error
	find := func(_, userID []byte) (webauthn.User, error) {
		user, err := m.Database.(AccountStore).FindUserByID(ctx, string(userID))
		if err == nil {
			var found passkeyUser
			if found, err = m.withPasskeys(ctx, user); err == nil {
				return found, nil
			}
		}
		if !errors.Is(err, ErrUserNotFound) {
			storeErr = err
		}
		return nil, err
	}
	found, credential, err := m.passkeys.FinishPasskeyLogin(find, start.Session, c.Request)
	if storeErr != nil {
		m.passkeyFailed(c, "find user", storeErr)
		return
	}
	if err != nil {
		message(c, http.StatusUnauthorized, "This passkey does not work here. Sign in another way.")
		return
	}
	user := found.(passkeyUser).User
	if credential.Authenticator.CloneWarning {
		m.Logger.Warn("auth-api: passkey refused, its counter went back", "user", user.ID)
		message(c, http.StatusUnauthorized, "This passkey does not work here. Sign in another way.")
		return
	}
	if !m.useChallenge(c, start.Session) {
		return
	}
	data, err := json.Marshal(credential)
	if err == nil {
		err = m.Database.(PasskeyStore).UpdatePasskey(ctx, passkeyID(credential.ID), data)
	}
	if err != nil {
		m.passkeyFailed(c, "update", err)
		return
	}
	m.startSession(c, user)
}

// startPasskey [Route]: POST /api/account/passkeys/start
func (m *Module) startPasskey(c *gin.Context) {
	user, _ := m.CurrentUser(c)
	name := strings.TrimSpace(c.PostForm("name"))
	if name == "" || !utf8.ValidString(name) || strings.ContainsRune(name, 0) || utf8.RuneCountInString(name) > 50 {
		message(c, http.StatusBadRequest, "Give the passkey a name of 1 to 50 characters.")
		return
	}
	// Asks for the password, so an open browser is not enough to add a way in.
	if len(user.PasswordHash) > 0 && !m.checkPassword(c, user, c.PostForm("current")) {
		return
	}
	owner, err := m.withPasskeys(c.Request.Context(), user)
	if err != nil {
		m.passkeyFailed(c, "list", err)
		return
	}
	if len(owner.credentials) >= maxPasskeys {
		message(c, http.StatusConflict, "You already have 10 passkeys. Remove one first.")
		return
	}
	options, session, err := m.passkeys.BeginRegistration(owner, webauthn.WithExclusions(webauthn.Credentials(owner.credentials).CredentialDescriptors()))
	if err != nil {
		m.passkeyFailed(c, "start", err)
		return
	}
	m.beginPasskey(c, passkeyStart{Session: *session, Name: name}, options)
}

// finishPasskey [Route]: POST /api/account/passkeys/finish
func (m *Module) finishPasskey(c *gin.Context) {
	user, _ := m.CurrentUser(c)
	start, ok := m.startedPasskey(c)
	if !ok {
		return
	}
	credential, err := m.passkeys.FinishRegistration(passkeyUser{User: user}, start.Session, c.Request)
	if err != nil {
		message(c, http.StatusBadRequest, "Could not add the passkey. Please try again.")
		return
	}
	if !m.useChallenge(c, start.Session) {
		return
	}
	data, err := json.Marshal(credential)
	if err == nil {
		err = m.Database.(PasskeyStore).CreatePasskey(c.Request.Context(), Passkey{ID: passkeyID(credential.ID), UserID: user.ID, Name: start.Name, Data: data, CreatedAt: time.Now()})
	}
	if err != nil {
		m.passkeyFailed(c, "save", err)
		return
	}
	redirect(c, m.Routes.AccountPage)
}

// deletePasskey [Route]: POST /api/account/passkeys/delete
func (m *Module) deletePasskey(c *gin.Context) {
	user, _ := m.CurrentUser(c)
	if err := m.Database.(PasskeyStore).DeletePasskey(c.Request.Context(), user.ID, c.PostForm("id")); err != nil {
		m.passkeyFailed(c, "delete", err)
		return
	}
	redirect(c, m.Routes.AccountPage)
}

// forgetPasskeys [Private]: deletes every passkey of a user.
func (m *Module) forgetPasskeys(ctx context.Context, userID string) error {
	if m.passkeys == nil {
		return nil
	}
	return m.Database.(PasskeyStore).DeleteUserPasskeys(ctx, userID)
}
