# Initialize auth-api

```go
key, err := authapi.NewSessionKey()
if err != nil {
    log.Fatal(err)
}

// Default SQLite database: Init opens auth.db and auto-migrates the users,
// identities, and password-reset tables. No driver import is needed for SQLite.
users := sqlstore.New(sqlstore.Config{
    Dialect: sqlstore.SQLite,
    DSN:     "auth.db",
    // SkipAutoMigrate: true disables table creation in Init.
})
config := authapi.Config{
    Router: router,
    Database: users,
    Prefix: "/auth", // optional; prefixes all default page and backend routes
    UI: nil, // optional; set an authapi.Frontend to replace the built-in UI
    SessionKey: key, // load a stable secret from environment/config in production
    // SessionJWT keeps revocable session IDs in the database (the default in
    // this demo); SessionCookie is a stateless HMAC-signed cookie.
    SessionMode: authapi.SessionJWT,
    // Used for reset links and OAuth callbacks instead of trusting Host headers.
    PublicBaseURL: "https://app.example.com",
    FrontendOptions: config.Style{Theme: "default"},
    // ResetNotifier: notify.NewSMTP(...), // email, Telegram, SMS, or custom
    // SendPasswordReset: func(ctx context.Context, to, resetURL string) error { ... },
}
auth := authapi.New(config)
if err := auth.Init(); err != nil {
    log.Fatal(err)
}
```

You can also pass an existing `*sql.DB` using `sqlstore.New(sqlstore.Config{DB: db, Dialect: sqlstore.MySQL})`,
or `&sqlstore.Store{DB: db, Dialect: sqlstore.PostgreSQL}`. SQLite is bundled;
import and register the MySQL/PostgreSQL driver in the application when using
those dialects. `sqlstore.Store` also exposes `AutoMigrate(ctx)` for manual
migrations.

`auth.Init()` initializes the store, runs migrations, and mounts the default
frontend and backend routes. The default SQLite configuration creates `auth.db`
and the `auth_users`, `auth_users_identities`,
`auth_users_password_resets`, and `auth_users_sessions` tables automatically.
Set `SkipAutoMigrate: true`
to manage migrations yourself, or call `store.AutoMigrate(ctx)` explicitly.
For `sqlstore.MySQL` or `sqlstore.PostgreSQL`, import and register the matching
driver and provide its DSN. If the driver registers a different name, set
`DriverName`, for example `sqlstore.Config{Dialect: sqlstore.PostgreSQL, DriverName: "pgx", DSN: ...}`
after importing `github.com/jackc/pgx/v5/stdlib`.

To replace the frontend, set `Config.UI` to any implementation of
`authapi.Frontend`. It receives the configured paths and `FrontendOptions` in
its `Mount` call. To use another database, implement `authapi.Store`; optionally
implement `Init(context.Context) error` to initialize its schema during
`auth.Init()`. `sqlstore.Store` also implements `authapi.ExternalIdentityStore`.

## Sessions

`SessionMode` selects how sessions are stored:

- `authapi.SessionJWT` signs an HS256 JWT and stores only its random session ID
  in `auth_users_sessions`. `Module.CurrentUser` checks that record, so logout,
  password reset, or deleting the row revokes the session immediately.
- `authapi.SessionCookie` is the stateless HMAC-signed cookie. It also embeds a
  password-hash version, so a password reset invalidates older cookies.

Both modes set the token in an `HttpOnly`, `SameSite=Lax` cookie and accept
`Authorization: Bearer <token>` for API clients. A form login that sends
`Accept: application/json` returns the token in the JSON body. The token is not
written to the server log. `SessionKey` must be at least 32 bytes; generate one
with `authapi.NewSessionKey()` or `openssl rand -hex 32` and keep it stable.
`PublicBaseURL` should be the canonical external URL; without it, reset links and
OAuth callbacks are only built for loopback hosts.

## Google and Telegram auth

External providers use the same `Config` → `New(config)` → `Init()` pattern.
Pass them in `authapi.Config.Providers`:

```go
providers := []authapi.Provider{
    authapi.NewGoogleProvider(authapi.GoogleConfig{
        ClientID:     os.Getenv("GOOGLE_CLIENT_ID"),
        ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),
        // Optional; defaults to <scheme>://<host><prefix>/api/oauth/google/callback
        RedirectURL:  os.Getenv("GOOGLE_REDIRECT_URL"),
    }),
    authapi.NewTelegramProvider(authapi.TelegramConfig{
        BotToken:    os.Getenv("TELEGRAM_BOT_TOKEN"),
        BotUsername: os.Getenv("TELEGRAM_BOT_USERNAME"),
        // Optional; defaults to <scheme>://<host><prefix>/api/oauth/telegram/callback
        RedirectURL: os.Getenv("TELEGRAM_REDIRECT_URL"),
    }),
}

config := authapi.Config{
    Router:          router,
    Database:        users,
    Prefix:          "/auth",
    SessionKey:      key,
    FrontendOptions: config.Style{Theme: "default"},
    Providers:       providers,
}
auth := authapi.New(config)
if err := auth.Init(); err != nil {
    log.Fatal(err)
}
```

`Init()` mounts these routes automatically:

- `GET <prefix>/api/oauth/:provider` starts the flow (`google` redirects to
  Google; `telegram` renders the Telegram Login Widget page).
- `GET|POST <prefix>/api/oauth/:provider/callback` verifies the response,
  links the provider to an existing account by verified email when possible,
  or creates a new account, then sets the normal session cookie.

Set Google's authorized redirect URI to
`<origin><prefix>/api/oauth/google/callback`, and configure the Telegram bot's
domain/login widget to use that Telegram callback URL. `Database` must implement
`authapi.ExternalIdentityStore` when `Providers` is non-empty; `sqlstore.Store`
does this out of the box.

## Forgot password, reset link, and reset code

`POST <prefix>/api/forget` creates a single-use reset token (default TTL 1 hour),
stores only its SHA-256 hash in `auth_users_password_resets`, and builds a link
to `<prefix>/reset?token=...`. The same token is also supplied as the reset code,
so email, Telegram, or SMS can deliver either a link or a typed code.
`POST <prefix>/api/reset` accepts `token` or `code`, validates the token, updates
the bcrypt password, and redirects to login. The store must implement
`authapi.PasswordResetStore` (`sqlstore.Store` does).

Configure `Config.ResetNotifier` with any implementation of
`authapi.PasswordResetNotifier`. The optional `notify` subpackage ships SMTP,
Telegram, Twilio SMS, and `Multi` senders:

```go
import "github.com/SORNISITH/auth-api/notify"

ResetNotifier: notify.NewMulti(
    notify.NewSMTP(notify.SMTPConfig{
        Host: "smtp.example.com", Port: 587,
        Username: "user", Password: "secret", From: "noreply@example.com",
    }),
    notify.NewTelegram(notify.TelegramConfig{
        BotToken: os.Getenv("TELEGRAM_BOT_TOKEN"), ChatID: os.Getenv("RESET_TELEGRAM_CHAT_ID"),
    }),
    notify.NewTwilio(notify.TwilioConfig{
        AccountSID: os.Getenv("TWILIO_ACCOUNT_SID"),
        AuthToken: os.Getenv("TWILIO_AUTH_TOKEN"),
        From: os.Getenv("TWILIO_FROM"),
        To: os.Getenv("RESET_PHONE"),
    }),
)
```

SMTP port 587 uses STARTTLS and port 465 uses implicit TLS. Third-party relays
use the same fields. The Telegram and Twilio senders in the demo use one fixed
test destination from the environment; in production, resolve the destination
for the account and call `SendReset`/`SendSMS` directly. The legacy
`Config.SendPasswordReset` callback still works when `ResetNotifier` is nil.

If neither is configured, the request is accepted but no token is created. For a
local demo, `Config.DevResetFallback` (with `AUTH_DEV_RESET=1`) returns the link
and code in the response, but only for loopback requests. Never enable it on a
public host.

## Use auth from another module

`*authapi.Module` implements `authapi.Authenticator` and can be injected into
another module's config:

```go
type Config struct {
    Router gin.IRouter
    Auth   authapi.Authenticator
}

// Protect a page or API route:
router.GET("/dashboard", cfg.Auth.RequireAuth(), func(c *gin.Context) {
    user, ok := authapi.CurrentUser(c) // injected by RequireAuth
    ...
})

// Or inject the user without blocking anonymous requests:
router.GET("/public", cfg.Auth.InjectUser(), func(c *gin.Context) {
    user, ok := authapi.CurrentUser(c)
    ...
})
```

`RequireAuth()` returns `401 {"authenticated":false}` for `/api/...` or JSON
requests and redirects browser requests to the configured login page.

## Extending with another provider

Modules follow the same shape: a `Config` struct, a constructor, and `Init()`.
To add a new sign-in provider, implement `authapi.Provider` plus either
`authapi.OAuthProvider` (authorization-code redirect flow) or
`authapi.CallbackProvider` (signed callback parameters). Implement
`authapi.InteractiveProvider` if the provider needs its own start page, like
Telegram. Add it to `Config.Providers`; the default frontend renders its button
and the backend mounts its routes without any other changes. Provider-specific
settings belong in that provider's own `Config` struct.
