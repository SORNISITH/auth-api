// Package authapi provides reusable login and registration routes for Gin.
package authapi

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

var (
	ErrUserNotFound = errors.New("user not found")
	// ErrEmailExists is returned by Store.CreateUser when the email is taken.
	ErrEmailExists = errors.New("email already exists")
)

// User is the minimum account data the auth module needs. Store implementations
// should keep PasswordHash private at rest and enforce uniqueness on Email.
type User struct {
	ID           string
	Email        string
	Username     string
	PasswordHash []byte
}

// Store is implemented by the application using its chosen database. CreateUser
// must fail when the email already exists; FindUserByEmail should return
// ErrUserNotFound when there is no matching account.
type Store interface {
	CreateUser(ctx context.Context, email, username string, passwordHash []byte) (User, error)
	FindUserByEmail(ctx context.Context, email string) (User, error)
}

// Routes defines the paths the frontend should render links and forms for.
type Routes struct {
	LoginPage, LoginAdminPage, RegisterPage, ForgetPage, ResetPage, WelcomePage string
	LoginBackend, LoginAdminBackend, RegisterBackend, ForgetBackend             string
	ResetBackend, LogoutBackend                                                 string
	OAuthStart, OAuthCallback                                                   string
}

// FrontendConfig is passed to an injected frontend. Options is frontend-specific.
type FrontendConfig struct {
	Routes    Routes
	Options   any
	Providers []ProviderLink
}

// Frontend mounts the auth pages. Implement it to use a different UI.
type Frontend interface {
	Mount(router gin.IRouter, config FrontendConfig) error
}

// Config controls the frontend, routes, session cookie, and database adapter.
type Config struct {
	Router          gin.IRouter
	Database        Store
	UI              Frontend
	Prefix          string
	Routes          Routes
	FrontendOptions any
	SessionKey      []byte
	CookieName      string
	CookieSecure    bool
	SessionMode     SessionMode
	SessionTTL      time.Duration
	// PublicBaseURL is the canonical external URL used for reset links and
	// OAuth callbacks. When empty, request links are only built for loopback
	// hosts, which keeps a local demo working without trusting Host headers.
	PublicBaseURL string
	// AdminEmails lists accounts allowed to use the admin login endpoint. The
	// admin page is refused when this is empty.
	AdminEmails []string
	// DevResetFallback returns the reset link and code in the HTTP response
	// when no notifier is configured. Only works for loopback requests; never
	// enable it outside local development.
	DevResetFallback bool
	// LoginRateLimit is the number of failed logins allowed per LoginRateWindow
	// for one IP and email. Defaults to 10; a negative value disables it.
	LoginRateLimit  int
	LoginRateWindow time.Duration
	// ResetTokenTTL controls how long a password reset link is valid.
	// Defaults to one hour.
	ResetTokenTTL time.Duration
	// ResetNotifier delivers reset links and optional verification codes by
	// email, Telegram, SMS, or any custom channel. When nil and no
	// SendPasswordReset or DevResetFallback is configured, the reset request is
	// accepted but no token is created.
	ResetNotifier PasswordResetNotifier
	// SendPasswordReset is the legacy link-only delivery callback. It is used
	// only when ResetNotifier is nil.
	SendPasswordReset func(ctx context.Context, to, resetURL string) error
	// Providers adds external sign-in and registration backends (Google,
	// Telegram, or custom Provider implementations).
	Providers []Provider
}

// Module wires auth handlers and pages to the configured router.
type Module struct {
	Config
	providers  map[string]Provider
	limiter    *keyLimiter
	sameOrigin gin.HandlerFunc
}

// New creates an auth module from Config.
func New(config Config) *Module {
	return &Module{Config: config}
}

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
	if c.CookieName == "" {
		c.CookieName = "auth_session"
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
	c.Routes = prefixRoutes(c.Prefix, defaultRoutes(c.Routes))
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
	if err := frontend.Mount(c.Router, FrontendConfig{Routes: c.Routes, Options: c.FrontendOptions, Providers: links}); err != nil {
		return fmt.Errorf("auth-api: mount frontend: %w", err)
	}
	c.Router.POST(c.Routes.LoginBackend, m.sameOrigin, m.login)
	c.Router.POST(c.Routes.LoginAdminBackend, m.sameOrigin, m.adminLogin)
	c.Router.POST(c.Routes.RegisterBackend, m.sameOrigin, m.register)
	c.Router.POST(c.Routes.ForgetBackend, m.sameOrigin, m.forgetPassword)
	c.Router.POST(c.Routes.ResetBackend, m.sameOrigin, m.resetPassword)
	c.Router.POST(c.Routes.LogoutBackend, m.sameOrigin, m.logout)
	if len(m.providers) > 0 {
		c.Router.GET(c.Routes.OAuthStart+"/:provider", m.providerStart)
		c.Router.GET(c.Routes.OAuthCallback+"/:provider/callback", m.providerCallback)
		c.Router.POST(c.Routes.OAuthCallback+"/:provider/callback", m.providerCallback)
	}
	return nil
}

func (m *Module) register(c *gin.Context) {
	if !m.limiter.allow("register|"+c.ClientIP(), 20, time.Hour) {
		message(c, http.StatusTooManyRequests, "Too many attempts. Try again later.")
		return
	}
	email := normalizedEmail(c.PostForm("email"))
	username := strings.TrimSpace(c.PostForm("username"))
	password := c.PostForm("password")
	if !validEmail(email) || len(username) < 3 || len(username) > 30 || len(password) < 8 || len(password) > maxPasswordLength {
		message(c, http.StatusBadRequest, "Enter a valid email, username, and a password between 8 and 1024 bytes.")
		return
	}
	hash, err := hashPassword(password)
	if err != nil {
		message(c, http.StatusInternalServerError, "Could not create account.")
		return
	}
	user, err := m.Database.CreateUser(c.Request.Context(), email, username, hash)
	if err != nil {
		if errors.Is(err, ErrEmailExists) {
			message(c, http.StatusConflict, "An account with that email may already exist.")
			return
		}
		logDatabaseError("create user", err)
		message(c, http.StatusInternalServerError, "Could not create account.")
		return
	}
	if _, _, err := m.setSession(c, user); err != nil {
		logDatabaseError("create session", err)
		message(c, http.StatusInternalServerError, "Could not create account.")
		return
	}
	redirect(c, m.Routes.WelcomePage)
}

func (m *Module) login(c *gin.Context) {
	email := normalizedEmail(c.PostForm("email"))
	password := c.PostForm("password")
	key := "login|" + c.ClientIP() + "|" + email
	if !m.limiter.allow(key, m.LoginRateLimit, m.LoginRateWindow) {
		message(c, http.StatusTooManyRequests, "Too many sign-in attempts. Try again later.")
		return
	}
	user, err := m.Database.FindUserByEmail(c.Request.Context(), email)
	hash := dummyPasswordHash
	hasPasswordHash := err == nil && len(user.PasswordHash) > 0
	if hasPasswordHash {
		hash = user.PasswordHash
	}
	// Always verify so unknown emails cost the same as known ones.
	candidate := password
	tooLong := len(candidate) > maxPasswordLength
	if tooLong {
		candidate = "auth-api-invalid-password"
	}
	matches, upgrade := verifyPassword(hash, candidate)
	if tooLong {
		matches = false
	}
	if err != nil || !hasPasswordHash || !matches {
		message(c, http.StatusUnauthorized, "Email or password is incorrect.")
		return
	}
	if upgrade {
		if upgraded, hashErr := hashPassword(password); hashErr != nil {
			log.Printf("auth-api: password hash upgrade failed for user %q: %v", user.ID, hashErr)
		} else if updater, ok := m.Database.(interface {
			UpdatePassword(context.Context, string, []byte) error
		}); ok {
			if updateErr := updater.UpdatePassword(c.Request.Context(), user.ID, upgraded); updateErr != nil {
				logDatabaseError("upgrade password hash", updateErr)
			} else {
				user.PasswordHash = upgraded
			}
		}
	}
	m.limiter.reset(key)
	token, expiresAt, err := m.setSession(c, user)
	if err != nil {
		logDatabaseError("create session", err)
		message(c, http.StatusInternalServerError, "Could not sign in.")
		return
	}
	if wantsJSON(c) {
		c.JSON(http.StatusOK, gin.H{
			"authenticated": true, "id": user.ID, "email": user.Email,
			"username": user.Username, "token": token, "expires_at": expiresAt.UTC(),
		})
		return
	}
	redirect(c, m.Routes.WelcomePage)
}

func (m *Module) adminLogin(c *gin.Context) {
	email := normalizedEmail(c.PostForm("email"))
	if !m.isAdmin(email) {
		message(c, http.StatusForbidden, "Admin sign-in is not configured for this account.")
		return
	}
	m.login(c)
}

func (m *Module) isAdmin(email string) bool {
	for _, admin := range m.AdminEmails {
		if normalizedEmail(admin) == email {
			return true
		}
	}
	return false
}

func (m *Module) logout(c *gin.Context) {
	if claims, ok := m.sessionClaims(c); ok && m.SessionMode == SessionJWT && claims.ID != "" {
		if store, ok := m.Database.(SessionStore); ok {
			if err := store.DeleteSession(c.Request.Context(), claims.ID); err != nil && !errors.Is(err, ErrSessionNotFound) {
				logDatabaseError("delete session", err)
			}
		}
	}
	http.SetCookie(c.Writer, &http.Cookie{Name: m.CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode})
	redirect(c, m.Routes.LoginPage)
}

func validEmail(email string) bool {
	if email == "" || len(email) > 320 || strings.ContainsAny(email, " \t\r\n") {
		return false
	}
	address, err := mail.ParseAddress(email)
	return err == nil && strings.EqualFold(address.Address, email)
}

func wantsJSON(c *gin.Context) bool {
	return strings.Contains(c.GetHeader("Accept"), "application/json")
}

func logDatabaseError(operation string, err error) {
	log.Printf("auth-api: %s failed: %v", operation, err)
}

func normalizedEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

func message(c *gin.Context, status int, text string) {
	c.Data(status, "text/html; charset=utf-8", []byte("<p role=\"alert\">"+html.EscapeString(text)+"</p>"))
}

func redirect(c *gin.Context, target string) {
	c.Header("HX-Redirect", target)
	c.Redirect(http.StatusSeeOther, target)
}

// NewSessionKey returns a cryptographically random key suitable for Config.SessionKey.
func NewSessionKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}
