// Package authapi:
//
//	auth := authapi.New(authapi.Config{Router: r, Database: store, SessionKey: key, Prefix: "/auth"})
//	err := auth.Init()
//
// Routes: GET /login /register /login/admin /forget /reset /welcome  POST /api/login /api/register ...
// Custom: Config{Routes, UI: authui.New(...), Database: Store, Providers, ResetNotifier}
package authapi

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/SORNISITH/auth-ui/config"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
)

var (
	ErrUserNotFound = errors.New("user not found")
	// ErrEmailExists [Public]: email is already used.
	ErrEmailExists = errors.New("email already exists")
)

// User [Public]: one account.
type User struct {
	ID           string
	Email        string
	Username     string
	PasswordHash []byte
}

// ContactEmail [Public]: returns the email to write to, "" for people who signed in without one, for example by phone.
func (u User) ContactEmail() string {
	if strings.HasSuffix(u.Email, externalEmailDomain) {
		return ""
	}
	return u.Email
}

// Store [Interface]: saves and finds accounts.
type Store interface {
	CreateUser(ctx context.Context, email, username string, passwordHash []byte) (User, error)
	FindUserByEmail(ctx context.Context, email string) (User, error)
}

// Routes [Public]: page and API paths.
type Routes = config.Routes

// FrontendConfig [Public]: settings passed to a Frontend.
type FrontendConfig = config.Mount

// Frontend [Interface]: mounts the auth pages.
type Frontend interface {
	Mount(router gin.IRouter, config FrontendConfig) error
}

// Config [Public]: settings and dependencies.
type Config struct {
	Router            gin.IRouter           // required
	Database          Store                 // required: sqlstore.New(...)
	UI                Frontend              // authui.New(authui.Config{Style: authui.Style{Theme: "dark"}}) (default auth-ui)
	Prefix            string                // "/auth"
	Routes            Routes                // Routes{LoginPage: "/signin"}
	SessionKey        []byte                // required, >= 32 bytes
	OldSessionKeys    [][]byte              // [][]byte{oldKey}: still accepted, never used to sign
	CookieName        string                // "auth_session"
	RefreshCookieName string                // "auth_session_refresh"
	CookieSecure      bool                  // true on https
	SessionMode       SessionMode           // SessionJWT | SessionCookie (default)
	SessionTTL        time.Duration         // 24h
	AccessTokenTTL    time.Duration         // 15m (jwt + refresh)
	RefreshTokenTTL   time.Duration         // 30d, < 0 off
	PublicBaseURL     string                // "https://app.com" (reset + oauth links)
	AdminEmails       []string              // []string{"root@example.com"} -> /login/admin; no sign-up, use AdminCreateUser
	DevResetFallback  bool                  // local only: reset link in response
	LoginRateLimit    int                   // 10 per window per email and IP, x10 per IP, x10 per email, < 0 off
	LoginRateWindow   time.Duration         // 15m
	ResetTokenTTL     time.Duration         // 1h
	ResetNotifier     PasswordResetNotifier // notify.FromEnv() | notify.NewSMTP(...)
	ConfirmNotifier   EmailConfirmNotifier  // notify.ConfirmFromEnv() -> sign-up needs a link from the email (default off)
	NoSignUp          bool                  // true -> no sign-up, also not with Providers: only AdminCreateUser makes accounts
	EnableAccount     bool                  // true -> page to change name, email, password and to delete the account
	EnablePasskeys    bool                  // true -> sign in with fingerprint, face or security key; needs EnableAccount and PublicBaseURL
	// OnDelete: func(ctx, user) error { return deleteUserData(ctx, user.ID) } -> before a user or an admin deletes the account
	OnDelete func(ctx context.Context, user User) error
	// OnLogin: func(c, user) { audit.LogUser(c, user, "login", "", nil) } -> after every sign-in and sign-up
	OnLogin   func(c *gin.Context, user User)
	Providers []Provider   // authapi.ProvidersFromEnv() | NewGoogleProvider(...)
	Logger    *slog.Logger // slog.Default()
}

// Module [Public]: auth module.
type Module struct {
	Config
	providers  map[string]Provider
	limiter    *keyLimiter
	sameOrigin gin.HandlerFunc
	sending    sync.WaitGroup
	passkeys   *webauthn.WebAuthn // nil without EnablePasskeys
}

// New [Public]: creates the module.
func New(config Config) *Module {
	return &Module{Config: config}
}

// Init [Public]: checks the config and mounts the routes.
func (m *Module) Init() error {
	c := &m.Config
	if c.Router == nil {
		return errors.New("auth-api: Router is required")
	}
	if c.Database == nil {
		return errors.New("auth-api: Database is required")
	}
	if initializer, ok := c.Database.(interface{ Init(context.Context) error }); ok {
		if err := initializer.Init(context.Background()); err != nil {
			return fmt.Errorf("auth-api: initialize database: %w", err)
		}
	}
	if len(c.SessionKey) < 32 {
		return errors.New("auth-api: SessionKey must be at least 32 bytes")
	}
	for _, key := range c.OldSessionKeys {
		if len(key) < 32 {
			return errors.New("auth-api: OldSessionKeys must be at least 32 bytes each")
		}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.CookieName == "" {
		c.CookieName = "auth_session"
	}
	if err := (&http.Cookie{Name: c.CookieName}).Valid(); err != nil {
		return fmt.Errorf("auth-api: CookieName %q: %w", c.CookieName, err)
	}
	if c.SessionMode == "" {
		c.SessionMode = SessionCookie
	}
	if c.SessionMode != SessionCookie && c.SessionMode != SessionJWT {
		return fmt.Errorf("auth-api: unknown SessionMode %q", c.SessionMode)
	}
	if c.SessionMode == SessionJWT {
		if _, ok := c.Database.(SessionStore); !ok {
			return errors.New("auth-api: SessionMode jwt requires a SessionStore")
		}
	}
	if c.SessionTTL <= 0 {
		c.SessionTTL = 24 * time.Hour
	}
	if c.SessionMode == SessionCookie {
		c.AccessTokenTTL = c.SessionTTL
	}
	if c.SessionMode == SessionJWT {
		_, refreshStore := c.Database.(RefreshSessionStore)
		if c.RefreshTokenTTL < 0 {
			c.RefreshTokenTTL = 0
		} else if c.RefreshTokenTTL == 0 && refreshStore {
			c.RefreshTokenTTL = 30 * 24 * time.Hour
		}
		if c.AccessTokenTTL <= 0 {
			c.AccessTokenTTL = c.SessionTTL
			if refreshStore && c.RefreshTokenTTL > 0 {
				c.AccessTokenTTL = 15 * time.Minute
			}
		}
		if c.RefreshTokenTTL > 0 {
			if !refreshStore {
				return errors.New("auth-api: refresh tokens require a RefreshSessionStore")
			}
			if _, ok := c.Database.(interface {
				FindUserByID(context.Context, string) (User, error)
			}); !ok {
				return errors.New("auth-api: refresh tokens require a store with FindUserByID")
			}
			if strings.TrimSpace(c.RefreshCookieName) == "" {
				c.RefreshCookieName = c.CookieName + "_refresh"
			}
		}
	}
	if c.ResetTokenTTL <= 0 {
		c.ResetTokenTTL = time.Hour
	}
	if c.LoginRateLimit == 0 {
		c.LoginRateLimit = 10
	}
	if c.LoginRateWindow <= 0 {
		c.LoginRateWindow = 15 * time.Minute
	}
	m.limiter = newKeyLimiter()
	m.sameOrigin = m.sameOriginGuard()
	m.providers = make(map[string]Provider, len(c.Providers))
	for _, provider := range c.Providers {
		if provider == nil {
			return errors.New("auth-api: Providers cannot contain nil")
		}
		name := strings.ToLower(strings.TrimSpace(provider.Name()))
		if name == "" {
			return errors.New("auth-api: provider Name is required")
		}
		if _, exists := m.providers[name]; exists {
			return fmt.Errorf("auth-api: duplicate provider %q", name)
		}
		if validator, ok := provider.(providerValidator); ok {
			if err := validator.Validate(); err != nil {
				return fmt.Errorf("auth-api: %w", err)
			}
		}
		m.providers[name] = provider
	}
	if len(m.providers) > 0 {
		if _, ok := c.Database.(ExternalIdentityStore); !ok {
			return errors.New("auth-api: Database must implement ExternalIdentityStore when Providers are configured")
		}
	}
	if c.EnableAccount {
		if _, ok := c.Database.(AccountStore); !ok {
			return errors.New("auth-api: EnableAccount requires an AccountStore")
		}
	}
	if c.EnablePasskeys {
		if err := m.initPasskeys(); err != nil {
			return err
		}
	}
	c.Routes = prefixRoutes(c.Prefix, defaultRoutes(uiRoutes(c.Routes, c.UI)))
	// Empty paths tell the UI to leave out these pages.
	if c.NoSignUp {
		c.Routes.RegisterPage, c.Routes.RegisterBackend = "", ""
	}
	if c.ConfirmNotifier == nil {
		c.Routes.ConfirmPage, c.Routes.ConfirmBackend = "", ""
	}
	if !c.EnableAccount {
		c.Routes.AccountPage, c.Routes.AccountBackend = "", ""
	}
	if !c.EnablePasskeys {
		c.Routes.PasskeyBackend = ""
	}
	links := make([]ProviderLink, 0, len(c.Providers))
	for _, provider := range c.Providers {
		name := strings.ToLower(strings.TrimSpace(provider.Name()))
		links = append(links, ProviderLink{
			Name:  name,
			Label: provider.Label(),
			URL:   c.Routes.OAuthStart + "/" + name,
		})
	}
	frontend := c.UI
	if frontend == nil {
		frontend = DefaultFrontend{}
	}
	if err := frontend.Mount(c.Router, FrontendConfig{Routes: c.Routes, Providers: links, User: m.pageUser}); err != nil {
		return fmt.Errorf("auth-api: mount frontend: %w", err)
	}
	c.Router.POST(c.Routes.LoginBackend, m.sameOrigin, m.login)
	c.Router.POST(c.Routes.LoginAdminBackend, m.sameOrigin, m.adminLogin)
	if !c.NoSignUp {
		c.Router.POST(c.Routes.RegisterBackend, m.sameOrigin, m.register)
	}
	c.Router.POST(c.Routes.ForgetBackend, m.sameOrigin, m.forgetPassword)
	c.Router.POST(c.Routes.ResetBackend, m.sameOrigin, m.resetPassword)
	c.Router.POST(c.Routes.LogoutBackend, m.sameOrigin, m.logout)
	if c.ConfirmNotifier != nil {
		c.Router.POST(c.Routes.ConfirmBackend, m.sameOrigin, m.confirmEmail)
	}
	if c.EnableAccount {
		m.mountAccount()
	}
	if c.EnablePasskeys {
		c.Router.POST(c.Routes.PasskeyBackend+"/start", m.sameOrigin, m.startPasskeyLogin)
		c.Router.POST(c.Routes.PasskeyBackend+"/finish", m.sameOrigin, m.finishPasskeyLogin)
	}
	if c.SessionMode == SessionJWT && c.RefreshTokenTTL > 0 {
		c.Router.POST(c.Routes.RefreshBackend, m.sameOrigin, m.refresh)
	}
	if len(m.providers) > 0 {
		c.Router.GET(c.Routes.OAuthStart+"/:provider", m.providerStart)
		c.Router.GET(c.Routes.OAuthCallback+"/:provider/callback", m.providerCallback)
		c.Router.POST(c.Routes.OAuthCallback+"/:provider/callback", m.providerCallback)
	}
	return nil
}

// register [Route]: POST /api/register
func (m *Module) register(c *gin.Context) {
	if !m.limiter.allow("register|"+c.ClientIP(), 20, time.Hour) {
		message(c, http.StatusTooManyRequests, "Too many attempts. Try again later.")
		return
	}
	email := normalizedEmail(c.PostForm("email"))
	username := strings.TrimSpace(c.PostForm("username"))
	password := c.PostForm("password")
	if !validEmail(email) || strings.HasSuffix(email, externalEmailDomain) || !validName(username) || !validPassword(password) {
		message(c, http.StatusBadRequest, "Enter a valid email, a username of 3 to 30 letters, numbers or dashes starting with a letter, and a password between 8 and 1024 bytes.")
		return
	}
	// Blocks sign-up with an admin email.
	if m.isAdmin(email) {
		message(c, http.StatusConflict, "An account with that email may already exist.")
		return
	}
	hash, err := hashPassword(password)
	if err != nil {
		message(c, http.StatusInternalServerError, "Could not create account.")
		return
	}
	if m.ConfirmNotifier != nil {
		m.sendConfirmation(c, confirmation{Email: email, Username: username, Hash: hash})
		return
	}
	m.createAccount(c, email, username, hash)
}

// createAccount [Private]: saves a new user and signs in.
func (m *Module) createAccount(c *gin.Context, email, username string, hash []byte) {
	user, err := m.Database.CreateUser(c.Request.Context(), email, username, hash)
	if err != nil {
		if errors.Is(err, ErrEmailExists) {
			message(c, http.StatusConflict, "An account with that email may already exist.")
			return
		}
		m.logDatabaseError("create user", err)
		message(c, http.StatusInternalServerError, "Could not create account.")
		return
	}
	if _, _, _, err := m.setSession(c, user); err != nil {
		m.logDatabaseError("create session", err)
		message(c, http.StatusInternalServerError, "Could not create account.")
		return
	}
	m.loggedIn(c, user)
	redirect(c, m.Routes.WelcomePage)
}

// login [Route]: POST /api/login
func (m *Module) login(c *gin.Context) { m.signIn(c, false) }

// adminLogin [Route]: POST /api/admin
func (m *Module) adminLogin(c *gin.Context) { m.signIn(c, true) }

// signIn [Private]: checks the password and starts a session.
func (m *Module) signIn(c *gin.Context, adminOnly bool) {
	email := normalizedEmail(c.PostForm("email"))
	password := c.PostForm("password")
	// Keeps long texts out of the limiter memory.
	if len(email) > 320 {
		message(c, http.StatusUnauthorized, "Email or password is incorrect.")
		return
	}
	key := "login|" + c.ClientIP() + "|" + email
	emailKey := "login-email|" + email
	if !m.limiter.allow("login-ip|"+c.ClientIP(), m.LoginRateLimit*10, m.LoginRateWindow) || !m.limiter.allow(key, m.LoginRateLimit, m.LoginRateWindow) ||
		!m.limiter.allow(emailKey, m.LoginRateLimit*10, m.LoginRateWindow) {
		message(c, http.StatusTooManyRequests, "Too many sign-in attempts. Try again later.")
		return
	}
	user, err := m.Database.FindUserByEmail(c.Request.Context(), email)
	hash := dummyPasswordHash
	hasPasswordHash := err == nil && len(user.PasswordHash) > 0
	if hasPasswordHash {
		hash = user.PasswordHash
	}
	// Checks a password for unknown emails too.
	candidate := password
	tooLong := len(candidate) > maxPasswordLength
	if tooLong {
		candidate = "auth-api-invalid-password"
	}
	matches, upgrade := verifyPassword(hash, candidate)
	if tooLong {
		matches = false
	}
	if err != nil || !hasPasswordHash || !matches || (adminOnly && !m.isAdmin(email)) {
		message(c, http.StatusUnauthorized, "Email or password is incorrect.")
		return
	}
	if upgrade {
		if upgraded, hashErr := hashPassword(password); hashErr != nil {
			m.Logger.Error("auth-api: password hash upgrade failed", "user", user.ID, "error", hashErr)
		} else if updater, ok := m.Database.(interface {
			UpdatePassword(context.Context, string, []byte) error
		}); ok {
			if updateErr := updater.UpdatePassword(c.Request.Context(), user.ID, upgraded); updateErr != nil {
				m.logDatabaseError("upgrade password hash", updateErr)
			} else {
				user.PasswordHash = upgraded
				if sessions, ok := m.Database.(SessionStore); ok {
					if err := sessions.DeleteUserSessions(c.Request.Context(), user.ID); err != nil {
						m.logDatabaseError("revoke sessions after password hash upgrade", err)
					}
				}
			}
		}
	}
	m.limiter.reset(key)
	m.limiter.reset(emailKey)
	token, refreshToken, expiresAt, err := m.setSession(c, user)
	if err != nil {
		m.logDatabaseError("create session", err)
		message(c, http.StatusInternalServerError, "Could not sign in.")
		return
	}
	m.loggedIn(c, user)
	if wantsJSON(c) {
		result := gin.H{
			"authenticated": true, "id": user.ID, "email": user.Email,
			"username": user.Username, "token": token, "access_token": token,
			"token_type": "Bearer", "expires_at": expiresAt.UTC(),
			"expires_in": int(time.Until(expiresAt).Seconds()),
		}
		if refreshToken != "" {
			result["refresh_token"] = refreshToken
			result["refresh_expires_at"] = time.Now().Add(m.RefreshTokenTTL).UTC()
		}
		c.JSON(http.StatusOK, result)
		return
	}
	redirect(c, m.Routes.WelcomePage)
}

// loggedIn [Private]: calls OnLogin.
func (m *Module) loggedIn(c *gin.Context, user User) {
	if m.OnLogin != nil {
		m.OnLogin(c, user)
	}
}

// isAdmin [Private]: reports whether the email is in AdminEmails.
func (m *Module) isAdmin(email string) bool {
	for _, admin := range m.AdminEmails {
		if normalizedEmail(admin) == email {
			return true
		}
	}
	return false
}

// logout [Route]: POST /api/logout
func (m *Module) logout(c *gin.Context) {
	if claims, ok := m.sessionClaims(c); ok && m.SessionMode == SessionJWT && claims.ID != "" {
		if store, ok := m.Database.(SessionStore); ok {
			if err := store.DeleteSession(c.Request.Context(), claims.ID); err != nil && !errors.Is(err, ErrSessionNotFound) {
				m.logDatabaseError("delete session", err)
			}
		}
	}
	if m.RefreshTokenTTL > 0 {
		refreshToken := strings.TrimSpace(c.GetHeader("X-Refresh-Token"))
		if refreshToken == "" {
			if cookie, err := c.Request.Cookie(m.RefreshCookieName); err == nil {
				refreshToken = cookie.Value
			}
		}
		if refreshToken != "" {
			if store, ok := m.Database.(RefreshSessionStore); ok {
				if err := store.RevokeRefreshToken(c.Request.Context(), hashRefreshToken(refreshToken)); err != nil && !errors.Is(err, ErrInvalidRefreshToken) {
					m.logDatabaseError("revoke refresh token", err)
				}
			}
		}
	}
	m.clearCookies(c)
	redirect(c, m.Routes.LoginPage)
}

// validEmail [Private]: checks the email format.
func validEmail(email string) bool {
	if email == "" || len(email) > 320 || strings.ContainsAny(email, " \t\r\n") {
		return false
	}
	address, err := mail.ParseAddress(email)
	return err == nil && strings.EqualFold(address.Address, email)
}

// wantsJSON [Private]: reports whether the client accepts JSON.
func wantsJSON(c *gin.Context) bool {
	return strings.Contains(c.GetHeader("Accept"), "application/json")
}

// logDatabaseError [Private]: logs a failed database operation.
func (m *Module) logDatabaseError(operation string, err error) {
	m.Logger.Error("auth-api: "+operation+" failed", "error", err)
}

// normalizedEmail [Private]: trims and lowercases an email.
func normalizedEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// message [Private]: writes a short HTML message.
func message(c *gin.Context, status int, text string) {
	role := "alert"
	if status < http.StatusBadRequest {
		role = "status"
	}
	c.Data(status, "text/html; charset=utf-8", []byte(`<p role="`+role+`">`+html.EscapeString(text)+"</p>"))
}

// redirect [Private]: sends the browser to another page.
func redirect(c *gin.Context, target string) {
	c.Header("HX-Redirect", target)
	c.Redirect(http.StatusSeeOther, target)
}

// NewSessionKey [Public]: returns a random key for Config.SessionKey.
func NewSessionKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}
