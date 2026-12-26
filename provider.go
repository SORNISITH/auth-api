package authapi

import (
	"context"
	"errors"
	"net/url"

	"github.com/SORNISITH/auth-ui/config"

	"github.com/gin-gonic/gin"
)

// ErrIdentityNotFound [Public]: no user is linked to this provider account.
var ErrIdentityNotFound = errors.New("identity not found")

// ExternalUser [Public]: identity returned by a provider.
type ExternalUser struct {
	Provider  string
	Subject   string
	Email     string
	Username  string
	Name      string
	AvatarURL string
}

// externalKey [Private]: place of the ExternalUser in the request.
const externalKey = "auth-api.external"

// External [Public]: returns what Google, Telegram or another provider said about the person, inside OnLogin.
func External(c *gin.Context) (ExternalUser, bool) {
	external, ok := c.Value(externalKey).(ExternalUser)
	return external, ok
}

// Provider [Interface]: external login provider.
type Provider interface {
	Name() string
	Label() string
}

// OAuthProvider [Interface]: provider with an authorization-code flow.
type OAuthProvider interface {
	Provider
	AuthCodeURL(state, redirectURI string) string
	Exchange(ctx context.Context, code, redirectURI string) (ExternalUser, error)
}

// CallbackProvider [Interface]: provider with a signed callback.
type CallbackProvider interface {
	Provider
	VerifyCallback(values url.Values) (ExternalUser, error)
}

// InteractiveProvider [Interface]: provider with its own start page.
type InteractiveProvider interface {
	Provider
	StartHTML(callbackURL string) string
}

// ExternalIdentityStore [Interface]: saves links between providers and users.
type ExternalIdentityStore interface {
	FindUserByProvider(ctx context.Context, provider, subject string) (User, error)
	LinkProvider(ctx context.Context, userID, provider, subject string) error
	CreateUserWithProvider(ctx context.Context, email, username, provider, subject string) (User, error)
}

// ProviderLink [Public]: provider button data for a Frontend.
type ProviderLink = config.ProviderLink

// redirectURLProvider [Interface]: provider with a fixed callback URL.
type redirectURLProvider interface {
	RedirectURL() string
}

// providerValidator [Interface]: provider that checks its settings.
type providerValidator interface {
	Validate() error
}
