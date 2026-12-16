package authapi

import (
	"context"
	"errors"
	"net/url"
)

// ErrIdentityNotFound is returned by ExternalIdentityStore.FindUserByProvider
// when no account is linked to the external provider subject yet.
var ErrIdentityNotFound = errors.New("identity not found")

// ExternalUser is the normalized identity returned by an external provider.
type ExternalUser struct {
	Provider  string
	Subject   string
	Email     string
	Username  string
	Name      string
	AvatarURL string
}

// Provider identifies an external login or registration backend.
type Provider interface {
	Name() string
	Label() string
}

// OAuthProvider implements the authorization-code flow. AuthCodeURL returns the
// provider consent URL and Exchange converts an authorization code into an
// ExternalUser.
type OAuthProvider interface {
	Provider
	AuthCodeURL(state, redirectURI string) string
	Exchange(ctx context.Context, code, redirectURI string) (ExternalUser, error)
}

// CallbackProvider verifies signed callback values, such as the Telegram Login
// Widget response, and returns the normalized identity.
type CallbackProvider interface {
	Provider
	VerifyCallback(values url.Values) (ExternalUser, error)
}

// InteractiveProvider renders a provider-specific start page. The auth module
// serves this page at the provider start route.
type InteractiveProvider interface {
	Provider
	StartHTML(callbackURL string) string
}

// ExternalIdentityStore is the optional Store extension required when Config
// has Providers. Identity records link a provider subject to a local user.
type ExternalIdentityStore interface {
	FindUserByProvider(ctx context.Context, provider, subject string) (User, error)
	LinkProvider(ctx context.Context, userID, provider, subject string) error
	CreateUserWithProvider(ctx context.Context, email, username, provider, subject string) (User, error)
}

// ProviderLink is the provider metadata passed to a Frontend so it can render
// sign-in and registration buttons.
type ProviderLink struct {
	Name  string
	Label string
	URL   string
}

// redirectURLProvider is an optional provider extension used to keep explicit
// callback URLs configured by the application.
type redirectURLProvider interface {
	RedirectURL() string
}

type providerValidator interface {
	Validate() error
}
