package authapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TelegramConfig configures the Telegram Login Widget provider.
type TelegramConfig struct {
	BotToken    string
	BotUsername string
	RedirectURL string
	// MaxAge is how old auth_date may be. Defaults to one hour.
	MaxAge time.Duration
	// Now is an optional clock override used by tests.
	Now func() time.Time
}

// TelegramProvider implements Provider, CallbackProvider, and
// InteractiveProvider for Telegram sign-in and registration.
type TelegramProvider struct {
	Config TelegramConfig
}

// NewTelegramProvider creates a Telegram provider using the shared Config pattern.
func NewTelegramProvider(config TelegramConfig) *TelegramProvider {
	return &TelegramProvider{Config: config}
}

func (p *TelegramProvider) Name() string  { return "telegram" }
func (p *TelegramProvider) Label() string { return "Continue with Telegram" }
func (p *TelegramProvider) RedirectURL() string {
	return p.Config.RedirectURL
}

func (p *TelegramProvider) Validate() error {
	if strings.TrimSpace(p.Config.BotToken) == "" {
		return errors.New("telegram provider: BotToken is required")
	}
	if strings.TrimSpace(p.Config.BotUsername) == "" {
		return errors.New("telegram provider: BotUsername is required")
	}
	return nil
}

// StartHTML renders a small page containing the official Telegram Login Widget.
// The widget redirects back to callbackURL with signed Telegram parameters.
func (p *TelegramProvider) StartHTML(callbackURL string) string {
	bot := strings.TrimPrefix(strings.TrimSpace(p.Config.BotUsername), "@")
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Continue with Telegram</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f5f6f8;color:#202733;font:16px system-ui,sans-serif}
.card{background:#fff;border:1px solid #d9dee7;border-radius:10px;padding:2rem;text-align:center;max-width:26rem}
p{color:#687385;font-size:.9rem}
</style>
</head>
<body>
<main class="card">
<h1>Continue with Telegram</h1>
<p>Authorize with Telegram to sign in or create your account.</p>
<script async src="https://telegram.org/js/telegram-widget.js?22"
  data-telegram-login="` + html.EscapeString(bot) + `"
  data-size="large"
  data-userpic="false"
  data-auth-url="` + html.EscapeString(callbackURL) + `"
  data-request-access="write"></script>
<p><a href="/">Back</a></p>
</main>
</body>
</html>`
}

func (p *TelegramProvider) VerifyCallback(values url.Values) (ExternalUser, error) {
	hash := strings.ToLower(strings.TrimSpace(values.Get("hash")))
	if hash == "" {
		return ExternalUser{}, errors.New("telegram provider: missing hash")
	}
	subject := strings.TrimSpace(values.Get("id"))
	if subject == "" {
		return ExternalUser{}, errors.New("telegram provider: missing id")
	}
	authDateRaw := strings.TrimSpace(values.Get("auth_date"))
	if authDateRaw == "" {
		return ExternalUser{}, errors.New("telegram provider: missing auth_date")
	}
	authDate, err := strconv.ParseInt(authDateRaw, 10, 64)
	if err != nil || authDate <= 0 {
		return ExternalUser{}, errors.New("telegram provider: invalid auth_date")
	}
	now := time.Now()
	if p.Config.Now != nil {
		now = p.Config.Now()
	}
	maxAge := p.Config.MaxAge
	if maxAge <= 0 {
		maxAge = time.Hour
	}
	age := now.Sub(time.Unix(authDate, 0))
	if age > maxAge {
		return ExternalUser{}, errors.New("telegram provider: login expired")
	}
	if age < -5*time.Minute {
		return ExternalUser{}, errors.New("telegram provider: auth_date is in the future")
	}

	checkString := telegramDataCheckString(values)
	secret := sha256.Sum256([]byte(p.Config.BotToken))
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte(checkString))
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(hash)) {
		return ExternalUser{}, errors.New("telegram provider: invalid hash")
	}

	firstName := strings.TrimSpace(values.Get("first_name"))
	lastName := strings.TrimSpace(values.Get("last_name"))
	name := strings.TrimSpace(firstName + " " + lastName)
	username := strings.TrimSpace(values.Get("username"))
	return ExternalUser{
		Provider:  p.Name(),
		Subject:   subject,
		Username:  username,
		Name:      name,
		AvatarURL: values.Get("photo_url"),
	}, nil
}

// VerifyCallbackWithSecret is kept internal to the provider file via
// telegramDataCheckString. The signed fields are every received field except
// "hash", sorted by key and joined as "key=value" lines.
func telegramDataCheckString(values url.Values) string {
	keys := make([]string, 0, len(values))
	for key, vals := range values {
		if key == "hash" || len(vals) == 0 {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, key := range keys {
		lines = append(lines, fmt.Sprintf("%s=%s", key, values.Get(key)))
	}
	return strings.Join(lines, "\n")
}
