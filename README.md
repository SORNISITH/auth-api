# auth-api: Login and accounts for Go

Adds sign-up with email check, login, logout, password reset, passkeys, an account page and Google or Telegram login to a Gin app. It stores users in SQLite, PostgreSQL or MySQL, keeps sessions safe, protects your routes, and comes with ready login pages from `auth-ui`.

## Configuration

```go
router := gin.New()
err := router.SetTrustedProxies(nil) // behind a proxy: []string{"127.0.0.1"}

cfg, err := authapi.ConfigFromEnv() // SESSION_KEY SESSION_MODE SESSION_TTL PUBLIC_BASE_URL ADMIN_EMAILS GOOGLE_* TELEGRAM_* ...
cfg.Router, cfg.Database, cfg.Prefix = router, store, "/auth"
cfg.ResetNotifier = notify.FromEnv() // SMTP_*
auth := authapi.New(cfg)
err = auth.Init()
```

Email check at sign-up and account page, both off by default:

```go
cfg.ConfirmNotifier = notify.ConfirmFromEnv() // SMTP_*
cfg.EnableAccount = true
cfg.OnDelete = func(ctx context.Context, user authapi.User) error {
	if hasOpenOrders(ctx, user.ID) {
		return authapi.DeleteRefused("Finish your orders first.") // the user sees this text
	}
	return deleteUserData(ctx, user.ID)
}
```

- The account is saved after the user opens the link and types the password again.
- Accounts from before, Google users and users made by an admin need no link.
- A new email in the account page needs a link too when `ConfirmNotifier` is set. Without it, and with `Providers`, the email cannot be changed.
- The app does not start when `EnableAccount` is on and your own store has no `authapi.AccountStore` methods.

Passkeys (FIDO2 / WebAuthn: fingerprint, face, screen lock or security key), off by default:

```go
cfg.EnableAccount = true // users add passkeys on the account page
cfg.EnablePasskeys = true
cfg.PublicBaseURL = "https://example.com" // on your computer: http://localhost:7273, not 127.0.0.1
```

- Passkeys belong to the domain: a new domain means every user adds a new passkey.
- A password reset removes all passkeys of the user, so an old thief cannot come back.
- At most 10 passkeys per user. The password stays as the second way in.
- Your own store: add the `authapi.PasskeyStore` methods.
- `SkipAutoMigrate`: run `store.AutoMigrate(ctx)` once for the new tables.

Change the key without signing users out:

```bash
SESSION_KEY=new-key
OLD_SESSION_KEYS=old-key   # comma-separated
```

- Remove the old key after `SESSION_TTL` and `ACCESS_TOKEN_TTL` have passed.
- Old key was leaked: do not list it.

With your own UI settings:

```go
ui := authui.New(authui.Config{
	Path:  authui.Path{LoginPage: "/signin"},
	Style: authui.Style{Theme: "dark", Primary: "#0a7"},
})

auth := authapi.New(authapi.Config{
	Router:     router,
	Database:   store,
	SessionKey: key,
	UI:         ui,
})
err := auth.Init()
```

- `auth-api` mounts the pages: no `Router` in `authui.Config`, no `ui.Init()`.
- Page paths in `ui` are used by `auth-api` too, with `Prefix` added.
- Same field in `Routes` and `ui`: `Routes` wins.
- No `UI`: default `auth-ui` pages.

Explicit:

```go
key, err := authapi.NewSessionKey()
if err != nil {
	log.Fatal(err)
}

store := sqlstore.New(sqlstore.Config{
	Dialect: sqlstore.SQLite,
	DSN:     "auth.db",
})

auth := authapi.New(authapi.Config{
	Router:        router,
	Database:      store,
	Prefix:        "/auth",
	SessionKey:    key,
	SessionMode:   authapi.SessionJWT,
	PublicBaseURL: "http://127.0.0.1:7273",
})
if err := auth.Init(); err != nil {
	log.Fatal(err)
}
```

### `authapi.Config`

| Field | Type | Default / Notes |
| --- | --- | --- |
| `Router` | `gin.IRouter` | Required |
| `Database` | `authapi.Store` | Required (`sqlstore.New(...)`) |
| `Prefix` | `string` | Optional route prefix (e.g. `"/auth"`) |
| `Routes` | `authapi.Routes` | Custom page and API paths |
| `UI` | `authapi.Frontend` | `authui.New(authui.Config{...})` or your own (default `auth-ui`) |
| `SessionKey` | `[]byte` | Required, >= 32 bytes |
| `OldSessionKeys` | `[][]byte` | Old keys that still work after a key change, >= 32 bytes each |
| `SessionMode` | `authapi.SessionMode` | `SessionCookie` or `SessionJWT` |
| `SessionTTL` | `time.Duration` | `24h` |
| `AccessTokenTTL` | `time.Duration` | `15m` with refresh support; otherwise `SessionTTL` |
| `RefreshTokenTTL` | `time.Duration` | `30d` when the database supports refresh sessions (`< 0` disables refresh) |
| `CookieName` | `string` | `"auth_session"` |
| `CookieSecure` | `bool` | `false` |
| `PublicBaseURL` | `string` | Base URL for reset links and OAuth callbacks |
| `AdminEmails` | `[]string` | Allowed admin login emails; cannot sign up, create with `AdminCreateUser` |
| `DevResetFallback` | `bool` | Loopback-only dev reset response |
| `LoginRateLimit` | `int` | `10` per email and IP, x10 per IP, x10 per email (`< 0` disables) |
| `LoginRateWindow` | `time.Duration` | `15m` |
| `ResetTokenTTL` | `time.Duration` | `1h` |
| `ResetNotifier` | `authapi.PasswordResetNotifier` | `notify.NewSMTP`, `NewTelegram`, `NewTwilio`, `NewMulti` |
| `ConfirmNotifier` | `authapi.EmailConfirmNotifier` | off; `notify.ConfirmFromEnv()`, `notify.NewSMTP` |
| `EnableAccount` | `bool` | `false`; `true` mounts the account page |
| `EnablePasskeys` | `bool` | `false`; needs `EnableAccount` and `PublicBaseURL` with a domain |
| `OnDelete` | `func(ctx, User) error` | runs before a user or an admin deletes the account; an error stops it |
| `OnLogin` | `func(*gin.Context, User)` | runs after every sign-in and sign-up; `authapi.External(c)`: name and picture from Google or Telegram |
| `Providers` | `[]authapi.Provider` | `authapi.NewGoogleProvider`, `NewTelegramProvider`, `phoneapi.New(...)` |
| `Logger` | `*slog.Logger` | `slog.Default()` |

### `sqlstore.Config`

| Field | Type | Notes |
| --- | --- | --- |
| `DB` | `*sql.DB` | Optional existing handle |
| `Dialect` | `sqlstore.Dialect` | `SQLite`, `PostgreSQL`, `MySQL` |
| `DSN` | `string` | Database connection string |
| `DriverName` | `string` | `sqlite`, `pgx` (or `postgres` when registered), `mysql` |
| `SkipAutoMigrate` | `bool` | Skip `AutoMigrate` in `Init` |

## Custom

```go
authapi.Config{
	Routes:        authapi.Routes{LoginPage: "/signin"},
	UI:            myUI,                           // implements authapi.Frontend
	Database:      myStore,                        // implements authapi.Store
	Providers:     []authapi.Provider{myProvider}, // implements authapi.Provider
	ResetNotifier: notify.NewMulti(notify.NewSMTP(smtpCfg), myNotifier),
}

func (u *MyUI) Mount(router gin.IRouter, cfg authapi.FrontendConfig) error {
	router.GET(cfg.Routes.LoginPage, u.login) // form posts to cfg.Routes.LoginBackend
	return nil
}
```

- `FindUserByID` in your own store (required for refresh tokens) must return the full user with `PasswordHash`.

### Other routers

- Gin is recommended: no adapter, one router.
- Other routers: Gin is still installed and runs inside, so each request passes two routers.
- Fiber: every request is converted; live streams (SSE) are not tested.

```go
g := gin.New() // auth-api mounts its pages here
_ = g.SetTrustedProxies(nil)
auth := authapi.New(authapi.Config{Router: g, Prefix: "/auth", Database: store, SessionKey: key})
err := auth.Init()

mux := http.NewServeMux() // or chi, Echo
mux.Handle("/auth/", g)
mux.Handle("/app/", authapi.Wrap(myHandler, auth.RequireAuth()))

user, ok := authapi.UserFromContext(r.Context()) // in myHandler
```

### Env

| Variable | Config |
| --- | --- |
| `SESSION_KEY` | `SessionKey` (required, >= 32) |
| `SESSION_MODE` | `jwt` (default) / `cookie` |
| `SESSION_TTL`, `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL` | durations |
| `PUBLIC_BASE_URL`, `COOKIE_SECURE` | `PublicBaseURL`, `CookieSecure` |
| `ADMIN_EMAILS`, `AUTH_DEV_RESET` | `AdminEmails`, `DevResetFallback` |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URL` | Google provider |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_BOT_USERNAME`, `TELEGRAM_REDIRECT_URL` | Telegram provider |
| `SMTP_*` | `notify.FromEnv()` |

## API

- `authapi.ConfigFromEnv() (Config, error)`
- `authapi.ProvidersFromEnv() []Provider`
- `authapi.New(config Config) *Module`
- `(m *Module) Init() error`
- `(m *Module) RequireAuth() gin.HandlerFunc`
- `(m *Module) InjectUser() gin.HandlerFunc`
- `(m *Module) CurrentUser(c *gin.Context) (User, bool)`
- `authapi.CurrentUser(c *gin.Context) (User, bool)`
- `(u User) ContactEmail() string`: `""` for people without an email, for example phone login
- `authapi.Wrap(next http.Handler, middleware ...gin.HandlerFunc) http.Handler`
- `authapi.UserFromContext(ctx context.Context) (User, bool)`
- `(m *Module) AdminListUsers(ctx) ([]User, error)`
- `(m *Module) AdminCreateUser(ctx, email, username, password string) (User, error)`
- `(m *Module) AdminUpdateUser(ctx, id, email, username string) (User, error)`
- `(m *Module) AdminSetPassword(ctx, id, password string) error` (revokes sessions)
- `(m *Module) AdminPasswordLink(ctx, email string, lifetime time.Duration) (string, error)`: works once, the new user chooses a password there
- `(m *Module) AdminDeleteUser(ctx, id string) error`
- `authapi.UserAdmin` interface (used by auth-perm UI)
- `(m *Module) SessionSelfTest() error`
- `(m *Module) Close(ctx context.Context) error` (after `server.Shutdown`, waits for reset messages)
- `authapi.NewSessionKey() ([]byte, error)`
- `authapi.NewGoogleProvider(GoogleConfig) *GoogleProvider`
- `authapi.NewTelegramProvider(TelegramConfig) *TelegramProvider`
- `sqlstore.New(sqlstore.Config) *Store`
- `(s *Store) AutoMigrate(ctx context.Context) error`
- `notify.FromEnv() PasswordResetNotifier`
- `notify.ConfirmFromEnv() EmailConfirmNotifier`
- `notify.ResetText(PasswordResetMessage) string` / `ConfirmText(EmailConfirmMessage) string`
- `notify.NewSMTP(SMTPConfig) *SMTP`
- `notify.NewTelegram(TelegramConfig) *Telegram`
- `notify.NewTwilio(TwilioConfig) *Twilio`
- `notify.NewMulti(...PasswordResetNotifier) *Multi`

## Endpoints

Under `Prefix` (default `""`):

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/login` | Login page |
| `GET` | `/register` | Register page |
| `GET` | `/login/admin` | Admin login page |
| `GET` | `/forget` | Forgot password page |
| `GET` | `/reset` | Reset password page |
| `GET` | `/welcome` | Signed-in welcome page |
| `GET` | `/confirm` | Page of the email link (`ConfirmNotifier`) |
| `GET` | `/account` | Account page (`EnableAccount`) |
| `POST` | `/api/login` | Email/password login |
| `POST` | `/api/admin` | Admin login |
| `POST` | `/api/register` | Create account |
| `POST` | `/api/forget` | Request password reset |
| `POST` | `/api/reset` | Confirm password reset |
| `POST` | `/api/logout` | Revoke session and clear cookie |
| `POST` | `/api/confirm` | Finish sign-up: `token` `password`; new email: `token` (`ConfirmNotifier`) |
| `POST` | `/api/passkey/start` `/api/passkey/finish` | Sign in with a passkey (`EnablePasskeys`) |
| `POST` | `/api/account/passkeys/start` `/finish` `/delete` | Add: `name` `current`; remove: `id` |
| `POST` | `/api/account/name` | Change name: `username` (`EnableAccount`) |
| `POST` | `/api/account/email` | Change email: `email` `current` |
| `POST` | `/api/account/password` | Change password: `current` `password` `confirm`; ends other sessions |
| `POST` | `/api/account/delete` | Delete the account: `sure=DELETE` `current`; not for `AdminEmails` |
| `POST` | `/api/refresh` | Rotate refresh token and issue a new access token (JWT mode) |
| `GET` | `/api/oauth/:provider` | Start OAuth login |
| `GET` / `POST` | `/api/oauth/:provider/callback` | OAuth callback |

## Security

| Item | Value |
| --- | --- |
| Password hash | Argon2id (bcrypt upgraded on login), max 1024 bytes |
| JWT access / refresh | `15m` / `30d`, refresh token single use in `POST /api/refresh` |
| Browser session | an expired access cookie is renewed with the refresh cookie on the next request |
| Visitor IP | Gin trusts `X-Forwarded-For` from everyone until you call `router.SetTrustedProxies(...)` |
| Telegram login | must start at `/api/oauth/telegram` in the same browser |
| Fixed limits per IP | sign-up 20 per hour; reset request 50, reset 20, per `LoginRateWindow` |
| Confirm link | encrypted, `24h`, 5 per email per `LoginRateWindow`; same reply for known and unknown emails |
| Passkey | user check (PIN, finger, face) required, challenge `5m` and single use |
| Password checks | 4 at the same time |
| Refresh | `POST /api/refresh` body `{"refresh_token":"..."}`, header `X-Refresh-Token`, or cookie |
