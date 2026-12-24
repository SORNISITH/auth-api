package authapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// GoogleConfig [Public]: Google sign-in settings.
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

// GoogleProvider [Public]: Google sign-in.
type GoogleProvider struct {
	Config GoogleConfig
}

// NewGoogleProvider [Public]: creates the Google provider.
func NewGoogleProvider(config GoogleConfig) *GoogleProvider {
	return &GoogleProvider{Config: config}
}

// Name [Public]: returns the provider ID.
func (p *GoogleProvider) Name() string { return "google" }

// Label [Public]: returns the button text.
func (p *GoogleProvider) Label() string { return "Continue with Google" }

// RedirectURL [Public]: returns the configured callback URL.
func (p *GoogleProvider) RedirectURL() string {
	return p.Config.RedirectURL
}

// Validate [Public]: checks the settings.
func (p *GoogleProvider) Validate() error {
	if strings.TrimSpace(p.Config.ClientID) == "" {
		return errors.New("google provider: ClientID is required")
	}
	if strings.TrimSpace(p.Config.ClientSecret) == "" {
		return errors.New("google provider: ClientSecret is required")
	}
	return nil
}

// oauthConfig [Private]: builds the OAuth2 client config.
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

// AuthCodeURL [Public]: returns the Google consent page URL.
func (p *GoogleProvider) AuthCodeURL(state, redirectURI string) string {
	return p.oauthConfig(redirectURI).AuthCodeURL(
		state,
		oauth2.AccessTypeOnline,
		oauth2.SetAuthURLParam("prompt", "select_account"),
	)
}

// Exchange [Public]: turns an authorization code into a user identity.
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
	base := "https://www.googleapis.com"
	if p.Config.UserInfoURL != "" {
		base = strings.TrimRight(p.Config.UserInfoURL, "/")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/userinfo/v2/me", nil)
	if err != nil {
		return ExternalUser{}, fmt.Errorf("google provider: userinfo request: %w", err)
	}
	response, err := authClient.Do(request)
	if err != nil {
		return ExternalUser{}, fmt.Errorf("google provider: userinfo request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ExternalUser{}, fmt.Errorf("google provider: userinfo returned %s", response.Status)
	}
	var info struct {
		ID            string `json:"id"`
		Email         string `json:"email"`
		VerifiedEmail bool   `json:"verified_email"`
		Name          string `json:"name"`
		Picture       string `json:"picture"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&info); err != nil {
		return ExternalUser{}, fmt.Errorf("google provider: read userinfo: %w", err)
	}
	if info.ID == "" {
		return ExternalUser{}, errors.New("google provider: userinfo has no subject")
	}
	if normalizedEmail(info.Email) == "" || !info.VerifiedEmail {
		return ExternalUser{}, errors.New("google provider: verified email is required")
	}
	username := strings.Split(info.Email, "@")[0]
	return ExternalUser{
		Provider:  p.Name(),
		Subject:   info.ID,
		Email:     normalizedEmail(info.Email),
		Username:  username,
		Name:      info.Name,
		AvatarURL: info.Picture,
	}, nil
}

// httpClient [Private]: returns the HTTP client to use.
func (p *GoogleProvider) httpClient() *http.Client {
	if p.Config.HTTPClient != nil {
		return p.Config.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}
