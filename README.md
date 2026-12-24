# auth-api

## Configuration

```go
cfg, err := authapi.ConfigFromEnv() // SESSION_KEY SESSION_MODE SESSION_TTL PUBLIC_BASE_URL ADMIN_EMAILS GOOGLE_* TELEGRAM_* ...
cfg.Router, cfg.Database, cfg.Prefix = router, store, "/auth"
cfg.ResetNotifier = notify.FromEnv() // SMTP_*
auth := authapi.New(cfg)
err = auth.Init()
```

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
	Router:          router,
	Database:        store,
	Prefix:          "/auth",
	SessionKey:      key,
	SessionMode:     authapi.SessionJWT,
	PublicBaseURL:   "http://127.0.0.1:7273",
	FrontendOptions: config.Style{Theme: "default"},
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
| `UI` | `authapi.Frontend` | Optional custom frontend (defaults to `auth-ui`) |
| `FrontendOptions` | `any` | Passed to `Frontend.Mount` (`config.Style`) |
| `SessionKey` | `[]byte` | Required, >= 32 bytes |
| `SessionMode` | `authapi.SessionMode` | `SessionCookie` or `SessionJWT` |
| `SessionTTL` | `time.Duration` | `24h` |
| `AccessTokenTTL` | `time.Duration` | `15m` with refresh support; otherwise `SessionTTL` |
| `RefreshTokenTTL` | `time.Duration` | `30d` when the database supports refresh sessions (`< 0` disables refresh) |
| `CookieName` | `string` | `"auth_session"` |
| `CookieSecure` | `bool` | `false` |
| `PublicBaseURL` | `string` | Base URL for reset links and OAuth callbacks |
| `AdminEmails` | `[]string` | Allowed admin login emails; cannot sign up, create with `AdminCreateUser` |
| `DevResetFallback` | `bool` | Loopback-only dev reset response |
| `LoginRateLimit` | `int` | `10` per email, x10 per IP (`< 0` disables) |
| `LoginRateWindow` | `time.Duration` | `15m` |
| `ResetTokenTTL` | `time.Duration` | `1h` |
| `ResetNotifier` | `authapi.PasswordResetNotifier` | `notify.NewSMTP`, `NewTelegram`, `NewTwilio`, `NewMulti` |
| `Providers` | `[]authapi.Provider` | `authapi.NewGoogleProvider`, `NewTelegramProvider` |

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
	Routes:          authapi.Routes{LoginPage: "/signin"},
	UI:              myFrontend,                       // implements authapi.Frontend
	FrontendOptions: config.Style{Theme: "dark"},
	Database:        myStore,                          // implements authapi.Store
	Providers:       []authapi.Provider{myProvider},   // implements authapi.Provider
	ResetNotifier:   notify.NewMulti(notify.NewSMTP(smtpCfg), myNotifier),
}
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
- `(m *Module) AdminListUsers(ctx) ([]User, error)`
- `(m *Module) AdminCreateUser(ctx, email, username, password string) (User, error)`
- `(m *Module) AdminUpdateUser(ctx, id, email, username string) (User, error)`
- `(m *Module) AdminSetPassword(ctx, id, password string) error` (revokes sessions)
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
| `POST` | `/api/login` | Email/password login |
| `POST` | `/api/admin` | Admin login |
| `POST` | `/api/register` | Create account |
| `POST` | `/api/forget` | Request password reset |
| `POST` | `/api/reset` | Confirm password reset |
| `POST` | `/api/logout` | Revoke session and clear cookie |
| `POST` | `/api/refresh` | Rotate refresh token and issue a new access token (JWT mode) |
| `GET` | `/api/oauth/:provider` | Start OAuth login |
| `GET` / `POST` | `/api/oauth/:provider/callback` | OAuth callback |

## Security

| Item | Value |
| --- | --- |
| Password hash | Argon2id (bcrypt upgraded on login), max 1024 bytes |
| JWT access / refresh | `15m` / `30d`, refresh token single use |
| Fixed limits per IP | sign-up 20 per hour; reset request 50, reset 20, per `LoginRateWindow` |
| Password checks | 4 at the same time |
| Refresh | `POST /api/refresh` body `{"refresh_token":"..."}`, header `X-Refresh-Token`, or cookie |
