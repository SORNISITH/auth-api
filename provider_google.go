package authapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	googleoauth2 "google.golang.org/api/oauth2/v2"
)

// GoogleConfig configures the Google OAuth2 provider. Endpoints and HTTPClient
// are optional and mainly useful for tests or compatible OIDC services.
type GoogleConfig struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	AuthURL      string
	TokenURL     string
	UserInfoURL  string
	HTTPClient   *http.Client
}

// GoogleProvider implements Provider and OAuthProvider for Google sign-in.
// It uses the official golang.org/x/oauth2 Google endpoint and the
// google.golang.org/api/oauth2/v2 (google-api-go-client) userinfo service.
type GoogleProvider struct {
	Config GoogleConfig
}

// NewGoogleProvider creates a Google provider using the shared Config pattern.
func NewGoogleProvider(config GoogleConfig) *GoogleProvider {
	return &GoogleProvider{Config: config}
}

func (p *GoogleProvider) Name() string  { return "google" }
func (p *GoogleProvider) Label() string { return "Continue with Google" }
func (p *GoogleProvider) RedirectURL() string {
	return p.Config.RedirectURL
}

func (p *GoogleProvider) Validate() error {
	if strings.TrimSpace(p.Config.ClientID) == "" {
		return errors.New("google provider: ClientID is required")
	}
	if strings.TrimSpace(p.Config.ClientSecret) == "" {
		return errors.New("google provider: ClientSecret is required")
	}
	return nil
}

func (p *GoogleProvider) oauthConfig(redirectURI string) *oauth2.Config {
	endpoint := google.Endpoint
	if p.Config.AuthURL != "" {
		endpoint.AuthURL = p.Config.AuthURL
	}
	if p.Config.TokenURL != "" {
		endpoint.TokenURL = p.Config.TokenURL
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	if redirectURI == "" {
		redirectURI = p.Config.RedirectURL
	}
	scopes := p.Config.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile"}
	}
	return &oauth2.Config{
		ClientID:     p.Config.ClientID,
		ClientSecret: p.Config.ClientSecret,
		RedirectURL:  redirectURI,
		Scopes:       scopes,
		Endpoint:     endpoint,
	}
}

func (p *GoogleProvider) AuthCodeURL(state, redirectURI string) string {
	return p.oauthConfig(redirectURI).AuthCodeURL(
		state,
		oauth2.AccessTypeOnline,
		oauth2.SetAuthURLParam("prompt", "select_account"),
	)
}

func (p *GoogleProvider) Exchange(ctx context.Context, code, redirectURI string) (ExternalUser, error) {
	if code == "" {
		return ExternalUser{}, errors.New("google provider: missing authorization code")
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, p.httpClient())
	token, err := p.oauthConfig(redirectURI).Exchange(ctx, code)
	if err != nil {
		return ExternalUser{}, fmt.Errorf("google provider: exchange code: %w", err)
	}
	if token.AccessToken == "" {
		return ExternalUser{}, errors.New("google provider: token response has no access token")
	}

	authClient := p.oauthConfig(redirectURI).Client(ctx, token)
	service, err := googleoauth2.New(authClient)
	if err != nil {
		return ExternalUser{}, fmt.Errorf("google provider: create oauth2 service: %w", err)
	}
	if p.Config.UserInfoURL != "" {
		service.BasePath = strings.TrimRight(p.Config.UserInfoURL, "/") + "/"
	}
	info, err := service.Userinfo.V2.Me.Get().Context(ctx).Do()
	if err != nil {
		return ExternalUser{}, fmt.Errorf("google provider: userinfo request: %w", err)
	}
	if info.Id == "" {
		return ExternalUser{}, errors.New("google provider: userinfo has no subject")
	}
	if normalizedEmail(info.Email) == "" {
		return ExternalUser{}, errors.New("google provider: verified email is required")
	}
	if info.VerifiedEmail == nil || !*info.VerifiedEmail {
		return ExternalUser{}, errors.New("google provider: verified email is required")
	}
	username := strings.Split(info.Email, "@")[0]
	return ExternalUser{
		Provider:  p.Name(),
		Subject:   info.Id,
		Email:     normalizedEmail(info.Email),
		Username:  username,
		Name:      info.Name,
		AvatarURL: info.Picture,
	}, nil
}

func (p *GoogleProvider) httpClient() *http.Client {
	if p.Config.HTTPClient != nil {
		return p.Config.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}
