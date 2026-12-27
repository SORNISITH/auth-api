package authapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const oauthStateCookie = "auth_oauth_state"

// providerStart [Route]: GET /api/oauth/:provider
func (m *Module) providerStart(c *gin.Context) {
	name := strings.ToLower(strings.TrimSpace(c.Param("provider")))
	provider, ok := m.providers[name]
	if !ok {
		message(c, http.StatusNotFound, "Unknown sign-in provider.")
		return
	}
	if oauth, ok := provider.(OAuthProvider); ok {
		state, err := randomURLToken(24)
		if err != nil {
			message(c, http.StatusInternalServerError, "Could not start sign-in.")
			return
		}
		m.setOAuthState(c, name, state)
		c.Redirect(http.StatusFound, oauth.AuthCodeURL(state, m.providerCallbackURL(c, name)))
		return
	}
	if interactive, ok := provider.(InteractiveProvider); ok {
		callback := m.providerCallbackURL(c, name)
		if usesState(provider) {
			state, err := randomURLToken(24)
			if err != nil {
				message(c, http.StatusInternalServerError, "Could not start sign-in.")
				return
			}
			m.setOAuthState(c, name, state)
			separator := "?"
			if strings.Contains(callback, "?") {
				separator = "&"
			}
			callback += separator + "state=" + state
		}
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(interactive.StartHTML(callback)))
		return
	}
	message(c, http.StatusBadRequest, "This provider cannot start sign-in.")
}

// providerCallback [Route]: GET POST /api/oauth/:provider/callback
func (m *Module) providerCallback(c *gin.Context) {
	name := strings.ToLower(strings.TrimSpace(c.Param("provider")))
	provider, ok := m.providers[name]
	if !ok {
		message(c, http.StatusNotFound, "Unknown sign-in provider.")
		return
	}
	if err := c.Request.ParseForm(); err != nil {
		message(c, http.StatusBadRequest, "Invalid sign-in response.")
		return
	}

	var external ExternalUser
	var err error
	switch p := provider.(type) {
	case OAuthProvider:
		if c.Request.Method != http.MethodGet {
			message(c, http.StatusMethodNotAllowed, "Invalid sign-in response.")
			return
		}
		if providerErr := c.Query("error"); providerErr != "" {
			m.clearOAuthState(c)
			message(c, http.StatusBadRequest, "Sign-in was cancelled or denied.")
			return
		}
		if err = m.verifyOAuthState(c, name, c.Query("state")); err != nil {
			message(c, http.StatusBadRequest, "Sign-in session expired. Please try again.")
			return
		}
		code := c.Query("code")
		if code == "" {
			message(c, http.StatusBadRequest, "Missing authorization code.")
			return
		}
		external, err = p.Exchange(c.Request.Context(), code, m.providerCallbackURL(c, name))
	case CallbackProvider:
		if usesState(provider) {
			if err = m.verifyOAuthState(c, name, c.Request.Form.Get("state")); err != nil {
				message(c, http.StatusBadRequest, "Sign-in session expired. Please try again.")
				return
			}
			c.Request.Form.Del("state") // not signed by the provider
		}
		external, err = p.VerifyCallback(c.Request.Form)
	default:
		message(c, http.StatusBadRequest, "This provider cannot handle sign-in callbacks.")
		return
	}
	if err != nil {
		m.Logger.Error("auth-api: provider callback failed", "provider", name, "error", err)
		message(c, http.StatusUnauthorized, "Could not verify sign-in. Please try again.")
		return
	}
	if strings.TrimSpace(external.Subject) == "" {
		message(c, http.StatusUnauthorized, "Could not verify sign-in. Please try again.")
		return
	}
	external.Provider = name
	m.completeExternalAuth(c, external)
}

// usesState [Private]: tells if the sign-in must end in the browser where it started.
func usesState(provider Provider) bool {
	p, ok := provider.(interface{ UsesState() bool })
	return ok && p.UsesState()
}

// completeExternalAuth [Private]: finds, links or creates the account and signs in.
func (m *Module) completeExternalAuth(c *gin.Context, external ExternalUser) {
	store, ok := m.Database.(ExternalIdentityStore)
	if !ok {
		message(c, http.StatusInternalServerError, "External sign-in is not configured.")
		return
	}
	c.Set(externalKey, external)
	ctx := c.Request.Context()
	user, err := store.FindUserByProvider(ctx, external.Provider, external.Subject)
	if err == nil {
		m.startSession(c, user)
		return
	}
	if !errors.Is(err, ErrIdentityNotFound) && !errors.Is(err, ErrUserNotFound) {
		m.Logger.Error("auth-api: find provider identity failed", "error", err)
		message(c, http.StatusInternalServerError, "Could not complete sign-in.")
		return
	}

	email := normalizedEmail(external.Email)
	if email != "" {
		existing, findErr := m.Database.FindUserByEmail(ctx, email)
		if findErr == nil {
			// Removes a password set by an unverified sign-up.
			if len(existing.PasswordHash) > 0 {
				if clearErr := m.clearPassword(ctx, existing.ID); clearErr != nil {
					m.Logger.Error("auth-api: clear unverified password failed", "error", clearErr)
					message(c, http.StatusConflict, "Could not link this sign-in method to the account.")
					return
				}
				existing.PasswordHash = []byte{}
			}
			if linkErr := store.LinkProvider(ctx, existing.ID, external.Provider, external.Subject); linkErr != nil {
				m.Logger.Error("auth-api: link provider identity failed", "error", linkErr)
				message(c, http.StatusConflict, "Could not link this sign-in method to the account.")
				return
			}
			m.startSession(c, existing)
			return
		}
		if !errors.Is(findErr, ErrUserNotFound) {
			m.Logger.Error("auth-api: find user by email failed", "error", findErr)
			message(c, http.StatusInternalServerError, "Could not complete sign-in.")
			return
		}
	}
	if m.NoSignUp {
		message(c, http.StatusForbidden, noSignUp)
		return
	}
	if email == "" {
		email = syntheticExternalEmail(external.Provider, external.Subject)
	}
	username := externalUsername(external)
	user, err = store.CreateUserWithProvider(ctx, email, username, external.Provider, external.Subject)
	if err != nil {
		// Uses the account created by a parallel callback.
		if existing, findErr := store.FindUserByProvider(ctx, external.Provider, external.Subject); findErr == nil {
			m.startSession(c, existing)
			return
		}
		m.Logger.Error("auth-api: create external user failed", "error", err)
		message(c, http.StatusConflict, "Could not create an account with this sign-in method.")
		return
	}
	m.startSession(c, user)
}

// clearPassword [Private]: removes the password and passkeys and signs the user out everywhere.
func (m *Module) clearPassword(ctx context.Context, userID string) error {
	store, ok := m.Database.(interface {
		UpdatePassword(context.Context, string, []byte) error
	})
	if !ok {
		return ErrNotSupported
	}
	if err := m.forgetPasskeys(ctx, userID); err != nil {
		return err
	}
	if err := store.UpdatePassword(ctx, userID, []byte{}); err != nil {
		return err
	}
	return m.revokeUserSessions(ctx, userID)
}

// providerCallbackURL [Private]: returns the callback URL of a provider.
func (m *Module) providerCallbackURL(c *gin.Context, name string) string {
	if provider, ok := m.providers[name]; ok {
		if configured, ok := provider.(redirectURLProvider); ok && strings.TrimSpace(configured.RedirectURL()) != "" {
			return configured.RedirectURL()
		}
	}
	base, err := m.publicBaseURL(c)
	if err != nil {
		m.Logger.Error("auth-api: public base URL", "error", err)
		return ""
	}
	return base + m.Routes.OAuthCallback + "/" + name + "/callback"
}

// startSession [Private]: creates a session and opens the welcome page.
func (m *Module) startSession(c *gin.Context, user User) {
	if _, _, _, err := m.setSession(c, user); err != nil {
		m.logDatabaseError("create session", err)
		message(c, http.StatusInternalServerError, "Could not complete sign-in.")
		return
	}
	m.loggedIn(c, user)
	redirect(c, m.Routes.WelcomePage)
}

// setOAuthState [Private]: saves the OAuth state in a cookie.
func (m *Module) setOAuthState(c *gin.Context, provider, state string) {
	expires := time.Now().Add(10 * time.Minute).Unix()
	payload := provider + "\n" + state + "\n" + strconv.FormatInt(expires, 10)
	mac := hmac.New(sha256.New, m.SessionKey)
	_, _ = mac.Write([]byte(payload))
	value := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	http.SetCookie(c.Writer, &http.Cookie{
		Name: oauthStateCookie, Value: value, Path: "/", Expires: time.Unix(expires, 0),
		MaxAge: 600, HttpOnly: true, Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
}

// verifyOAuthState [Private]: checks the OAuth state cookie.
func (m *Module) verifyOAuthState(c *gin.Context, provider, state string) error {
	cookie, err := c.Request.Cookie(oauthStateCookie)
	if err != nil {
		return errors.New("missing oauth state cookie")
	}
	m.clearOAuthState(c)
	if state == "" {
		return errors.New("missing oauth state")
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 2 {
		return errors.New("invalid oauth state cookie")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, m.SessionKey)
	_, _ = mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return errors.New("invalid oauth state signature")
	}
	fields := strings.Split(string(payload), "\n")
	if len(fields) != 3 || fields[0] != provider || fields[1] != state {
		return errors.New("oauth state mismatch")
	}
	expires, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || time.Now().Unix() >= expires {
		return errors.New("oauth state expired")
	}
	return nil
}

// clearOAuthState [Private]: deletes the OAuth state cookie.
func (m *Module) clearOAuthState(c *gin.Context) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name: oauthStateCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode,
	})
}

// randomURLToken [Private]: returns a random URL-safe token.
func randomURLToken(size int) (string, error) {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// externalEmailDomain [Private]: domain of emails made up for provider accounts.
const externalEmailDomain = "@external.local"

// syntheticExternalEmail [Private]: builds an email for providers that give none.
func syntheticExternalEmail(provider, subject string) string {
	safe := sanitizeUsernamePart(subject)
	if safe == "" {
		safe = "user"
	}
	if len(safe) > 64 {
		safe = safe[:64]
	}
	return provider + "_" + safe + externalEmailDomain
}

// externalUsername [Private]: picks a username from provider data.
func externalUsername(external ExternalUser) string {
	candidates := []string{external.Username}
	if external.Email != "" {
		local := external.Email
		if at := strings.IndexByte(local, '@'); at >= 0 {
			local = local[:at]
		}
		candidates = append(candidates, local)
	}
	candidates = append(candidates, external.Name, external.Provider+"_"+external.Subject)
	for _, candidate := range candidates {
		if username := normalizeUsername(candidate); username != "" {
			return username
		}
	}
	return "user_" + randomSuffix()
}

// normalizeUsername [Private]: converts text to a valid username.
func normalizeUsername(value string) string {
	value = strings.TrimSpace(value)
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == '.' || r == ' ':
			b.WriteByte('-')
		}
	}
	result := strings.Trim(b.String(), "-")
	if result == "" {
		return ""
	}
	if !((result[0] >= 'a' && result[0] <= 'z') || (result[0] >= 'A' && result[0] <= 'Z')) {
		result = "u" + result
	}
	if len(result) < 3 {
		result += "-user"
	}
	if len(result) > 30 {
		result = result[:30]
		result = strings.TrimRight(result, "-")
	}
	return result
}

// sanitizeUsernamePart [Private]: keeps letters, numbers, dash and underscore.
func sanitizeUsernamePart(value string) string {
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// randomSuffix [Private]: returns a short random suffix.
func randomSuffix() string {
	token, err := randomURLToken(4)
	if err != nil {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range token {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() < 4 {
		return "unknown"
	}
	result := b.String()
	if len(result) > 6 {
		result = result[:6]
	}
	return strings.ToLower(result)
}
