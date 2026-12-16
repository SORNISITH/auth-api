// Package authapi provides reusable login and registration routes for Gin.
package authapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

var ErrUserNotFound = errors.New("user not found")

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
	WelcomeBackend, ResetBackend, LogoutBackend                                 string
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
	SessionTTL      time.Duration
	// ResetTokenTTL controls how long a password reset link is valid.
	// Defaults to one hour.
	ResetTokenTTL time.Duration
	// ResetNotifier delivers reset links and optional verification codes by
	// email, Telegram, SMS, or any custom channel. When nil, the local demo
	// fallback displays them in the response.
	ResetNotifier PasswordResetNotifier
	// SendPasswordReset is the legacy link-only delivery callback. It is used
	// only when ResetNotifier is nil.
	SendPasswordReset func(ctx context.Context, to, resetURL string) error
	// Providers adds external sign-in and registration backends (Google,
	// Telegram, or custom Provider implementations).
	Providers []Provider
}

// Module wires default auth UI pages to register/login handlers. Init returns
// an error for missing required dependencies or an invalid signing key.
type Module struct {
	Config
	providers map[string]Provider
}

// New creates an auth module. The default UI is used when Config.UI is nil.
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
	if c.SessionTTL <= 0 {
		c.SessionTTL = 24 * time.Hour
	}
	if c.ResetTokenTTL <= 0 {
		c.ResetTokenTTL = time.Hour
	}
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
	c.Router.POST(c.Routes.LoginBackend, m.login)
	c.Router.POST(c.Routes.LoginAdminBackend, m.login)
	c.Router.POST(c.Routes.RegisterBackend, m.register)
	c.Router.POST(c.Routes.ForgetBackend, m.forgetPassword)
	c.Router.POST(c.Routes.ResetBackend, m.resetPassword)
	c.Router.POST(c.Routes.LogoutBackend, m.logout)
	if len(m.providers) > 0 {
		c.Router.GET(c.Routes.OAuthStart+"/:provider", m.providerStart)
		c.Router.GET(c.Routes.OAuthCallback+"/:provider/callback", m.providerCallback)
		c.Router.POST(c.Routes.OAuthCallback+"/:provider/callback", m.providerCallback)
	}
	return nil
}

func (m *Module) register(c *gin.Context) {
	email := normalizedEmail(c.PostForm("email"))
	username := strings.TrimSpace(c.PostForm("username"))
	password := c.PostForm("password")
	if email == "" || len(username) < 3 || len(username) > 30 || len(password) < 8 || len(password) > 72 {
		message(c, http.StatusBadRequest, "Enter a valid email, username, and a password between 8 and 72 bytes.")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		message(c, http.StatusInternalServerError, "Could not create account.")
		return
	}
	user, err := m.Database.CreateUser(c.Request.Context(), email, username, hash)
	if err != nil {
		message(c, http.StatusConflict, "An account with that email may already exist.")
		return
	}
	m.setSession(c, user)
	redirect(c, m.Routes.WelcomePage)
}

func (m *Module) login(c *gin.Context) {
	email := normalizedEmail(c.PostForm("email"))
	password := c.PostForm("password")
	user, err := m.Database.FindUserByEmail(c.Request.Context(), email)
	if err != nil || bcrypt.CompareHashAndPassword(user.PasswordHash, []byte(password)) != nil {
		message(c, http.StatusUnauthorized, "Email or password is incorrect.")
		return
	}
	m.setSession(c, user)
	redirect(c, m.Routes.WelcomePage)
}

func (m *Module) logout(c *gin.Context) {
	http.SetCookie(c.Writer, &http.Cookie{Name: m.CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode})
	redirect(c, m.Routes.LoginPage)
}

func (m *Module) setSession(c *gin.Context, user User) {
	expires := time.Now().Add(m.SessionTTL).Unix()
	payload := base64.RawURLEncoding.EncodeToString([]byte(user.ID + "\n" + user.Email + "\n" + fmt.Sprint(expires)))
	mac := hmac.New(sha256.New, m.SessionKey)
	_, _ = mac.Write([]byte(payload))
	value := payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	http.SetCookie(c.Writer, &http.Cookie{Name: m.CookieName, Value: value, Path: "/", Expires: time.Unix(expires, 0), MaxAge: int(m.SessionTTL.Seconds()), HttpOnly: true, Secure: m.CookieSecure, SameSite: http.SameSiteLaxMode})
}

// SessionUser verifies the signed cookie and returns the account identity.
// Applications can use it in their own authorization middleware.
func SessionUser(c *gin.Context, cookieName string, key []byte) (id, email string, ok bool) {
	cookie, err := c.Request.Cookie(cookieName)
	if err != nil || len(key) < 32 {
		return "", "", false
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 2 {
		return "", "", false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", false
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return "", "", false
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", false
	}
	fields := strings.Split(string(data), "\n")
	if len(fields) != 3 {
		return "", "", false
	}
	var expires int64
	if _, err := fmt.Sscan(fields[2], &expires); err != nil || time.Now().Unix() >= expires {
		return "", "", false
	}
	return fields[0], fields[1], fields[0] != ""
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
