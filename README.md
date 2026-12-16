# auth-api

![auth-api](screenshot.png)

## Configuration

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
| `CookieName` | `string` | `"auth_session"` |
| `CookieSecure` | `bool` | `false` |
| `PublicBaseURL` | `string` | Base URL for reset links and OAuth callbacks |
| `AdminEmails` | `[]string` | Allowed admin login emails |
| `DevResetFallback` | `bool` | Loopback-only dev reset response |
| `LoginRateLimit` | `int` | `10` (`< 0` disables) |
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
| `DriverName` | `string` | Optional `database/sql` driver override |
| `SkipAutoMigrate` | `bool` | Skip `AutoMigrate` in `Init` |

## Password storage

New registrations and password resets use Argon2id with a random salt. Existing
bcrypt hashes remain valid and are upgraded after a successful login when the
configured store supports password updates. Passwords may be up to 1024 bytes.

## API

- `authapi.New(config Config) *Module`
- `(m *Module) Init() error`
- `(m *Module) RequireAuth() gin.HandlerFunc`
- `(m *Module) InjectUser() gin.HandlerFunc`
- `(m *Module) CurrentUser(c *gin.Context) (User, bool)`
- `authapi.CurrentUser(c *gin.Context) (User, bool)`
- `(m *Module) SessionSelfTest() error`
- `authapi.NewSessionKey() ([]byte, error)`
- `authapi.NewGoogleProvider(GoogleConfig) *GoogleProvider`
- `authapi.NewTelegramProvider(TelegramConfig) *TelegramProvider`
- `sqlstore.New(sqlstore.Config) *Store`
- `(s *Store) AutoMigrate(ctx context.Context) error`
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
| `GET` | `/api/oauth/:provider` | Start OAuth login |
| `GET` / `POST` | `/api/oauth/:provider/callback` | OAuth callback |
