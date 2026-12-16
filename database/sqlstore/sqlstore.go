// Package sqlstore adapts database/sql connections for auth-api.
// SQLite is bundled with the pure-Go modernc driver for zero-setup use; import
// and register the MySQL or PostgreSQL driver in the application when needed.
package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	authapi "github.com/SORNISITH/auth-api"
	_ "modernc.org/sqlite"
)

type Dialect string

const (
	MySQL      Dialect = "mysql"
	PostgreSQL Dialect = "postgres"
	SQLite     Dialect = "sqlite"
)

var validTableName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Config sets the database handle, dialect, and migration options.
type Config struct {
	// DB is an existing database connection. When nil, Init opens one using
	// Dialect/DSN/DriverName. SQLite defaults to DSN "auth.db" and driver
	// "sqlite" (bundled pure-Go modernc.org/sqlite driver).
	DB *sql.DB
	// Dialect defaults to SQLite when empty.
	Dialect Dialect
	// DSN is used when DB is nil. Defaults to "auth.db" for SQLite.
	DSN string
	// Table is the users table name; default auth_users.
	Table string
	// DriverName overrides the database/sql driver used when DB is nil.
	DriverName string
	// SkipAutoMigrate disables creating tables during Init.
	SkipAutoMigrate bool
}

// Store is a database/sql implementation of authapi.Store.
type Store struct {
	DB              *sql.DB
	Dialect         Dialect
	Table           string
	DSN             string
	DriverName      string
	SkipAutoMigrate bool
	ownsDB          bool
}

var (
	_ authapi.Store                 = (*Store)(nil)
	_ authapi.ExternalIdentityStore = (*Store)(nil)
	_ authapi.PasswordResetStore    = (*Store)(nil)
	_ authapi.SessionStore          = (*Store)(nil)
)

// New creates a SQL store using the shared Config pattern.
func New(config Config) *Store {
	return &Store{
		DB:              config.DB,
		Dialect:         config.Dialect,
		Table:           config.Table,
		DSN:             config.DSN,
		DriverName:      config.DriverName,
		SkipAutoMigrate: config.SkipAutoMigrate,
	}
}

// Init opens the configured database and creates tables when migration is enabled.
func (s *Store) Init(ctx context.Context) error {
	if s.Dialect == "" {
		s.Dialect = SQLite
	}
	if s.Dialect != MySQL && s.Dialect != PostgreSQL && s.Dialect != SQLite {
		return fmt.Errorf("sqlstore: unsupported dialect %q", s.Dialect)
	}
	if s.Table == "" {
		s.Table = "auth_users"
	}
	if !validTableName.MatchString(s.Table) {
		return errors.New("sqlstore: Table must contain only letters, numbers, and underscores")
	}
	if s.DB == nil {
		driverName := s.DriverName
		if driverName == "" {
			switch s.Dialect {
			case SQLite:
				driverName = "sqlite"
			case MySQL:
				driverName = "mysql"
			case PostgreSQL:
				driverName = "postgres"
			}
		}
		dsn := s.DSN
		if dsn == "" {
			if s.Dialect != SQLite {
				return fmt.Errorf("sqlstore: DSN is required for %s", s.Dialect)
			}
			dsn = "auth.db"
		}
		openDSN := dsn
		if s.Dialect == SQLite {
			openDSN = sqlitePragmas(dsn)
		}
		db, err := sql.Open(driverName, openDSN)
		if err != nil {
			return fmt.Errorf("sqlstore: open %s: %w", driverName, err)
		}
		if err := db.PingContext(ctx); err != nil {
			_ = db.Close()
			return fmt.Errorf("sqlstore: connect %s: %w", driverName, err)
		}
		s.DB = db
		s.DSN = dsn
		s.DriverName = driverName
		s.ownsDB = true
	}
	if s.SkipAutoMigrate {
		return nil
	}
	return s.AutoMigrate(ctx)
}

// AutoMigrate creates the auth tables used by Store.
func (s *Store) AutoMigrate(ctx context.Context) error {
	if s.DB == nil {
		return errors.New("sqlstore: DB is required")
	}
	if s.Dialect != MySQL && s.Dialect != PostgreSQL && s.Dialect != SQLite {
		return fmt.Errorf("sqlstore: unsupported dialect %q", s.Dialect)
	}
	if s.Table == "" {
		s.Table = "auth_users"
	}
	if !validTableName.MatchString(s.Table) {
		return errors.New("sqlstore: Table must contain only letters, numbers, and underscores")
	}
	hashType := "BLOB"
	if s.Dialect == PostgreSQL {
		hashType = "BYTEA"
	}
	query := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		id VARCHAR(32) PRIMARY KEY,
		email VARCHAR(320) NOT NULL UNIQUE,
		username VARCHAR(30) NOT NULL,
		password_hash %s NOT NULL
	)`, s.Table, hashType)
	if _, err := s.DB.ExecContext(ctx, query); err != nil {
		return err
	}
	identitiesQuery := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		provider VARCHAR(32) NOT NULL,
		subject VARCHAR(255) NOT NULL,
		user_id VARCHAR(32) NOT NULL,
		PRIMARY KEY (provider, subject)
	)`, s.identitiesTable())
	if _, err := s.DB.ExecContext(ctx, identitiesQuery); err != nil {
		return err
	}
	resetsQuery := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		token_hash VARCHAR(64) PRIMARY KEY,
		user_id VARCHAR(32) NOT NULL,
		expires_at BIGINT NOT NULL
	)`, s.resetsTable())
	if _, err := s.DB.ExecContext(ctx, resetsQuery); err != nil {
		return err
	}
	sessionsQuery := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		id VARCHAR(64) PRIMARY KEY,
		user_id VARCHAR(32) NOT NULL,
		expires_at BIGINT NOT NULL
	)`, s.sessionsTable())
	_, err := s.DB.ExecContext(ctx, sessionsQuery)
	return err
}

// Close closes the database connection opened by Init.
func (s *Store) Close() error {
	if s.DB == nil || !s.ownsDB {
		return nil
	}
	return s.DB.Close()
}

func (s *Store) identitiesTable() string { return s.Table + "_identities" }
func (s *Store) resetsTable() string     { return s.Table + "_password_resets" }
func (s *Store) sessionsTable() string   { return s.Table + "_sessions" }

func (s *Store) ready() bool {
	return s.DB != nil && validTableName.MatchString(s.Table)
}

func (s *Store) CreateUser(ctx context.Context, email, username string, passwordHash []byte) (authapi.User, error) {
	if !s.ready() {
		return authapi.User{}, errors.New("sqlstore: call Init before using Store")
	}
	id, err := newID()
	if err != nil {
		return authapi.User{}, err
	}
	query := fmt.Sprintf("INSERT INTO %s (id, email, username, password_hash) VALUES (%s, %s, %s, %s)", s.Table, s.bind(1), s.bind(2), s.bind(3), s.bind(4))
	if _, err := s.DB.ExecContext(ctx, query, id, email, username, passwordHash); err != nil {
		if isUniqueViolation(err) {
			return authapi.User{}, fmt.Errorf("%w: %v", authapi.ErrEmailExists, err)
		}
		return authapi.User{}, err
	}
	return authapi.User{ID: id, Email: email, Username: username, PasswordHash: passwordHash}, nil
}

func (s *Store) FindUserByEmail(ctx context.Context, email string) (authapi.User, error) {
	if !s.ready() {
		return authapi.User{}, errors.New("sqlstore: call Init before using Store")
	}
	query := fmt.Sprintf("SELECT id, email, username, password_hash FROM %s WHERE email = %s", s.Table, s.bind(1))
	var user authapi.User
	err := s.DB.QueryRowContext(ctx, query, email).Scan(&user.ID, &user.Email, &user.Username, &user.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return authapi.User{}, authapi.ErrUserNotFound
	}
	return user, err
}

// FindUserByID returns the user record matching id.
func (s *Store) FindUserByID(ctx context.Context, id string) (authapi.User, error) {
	if !s.ready() {
		return authapi.User{}, errors.New("sqlstore: call Init before using Store")
	}
	query := fmt.Sprintf("SELECT id, email, username, password_hash FROM %s WHERE id = %s", s.Table, s.bind(1))
	var user authapi.User
	err := s.DB.QueryRowContext(ctx, query, id).Scan(&user.ID, &user.Email, &user.Username, &user.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return authapi.User{}, authapi.ErrUserNotFound
	}
	return user, err
}

// ListUsers returns all registered users ordered by email.
func (s *Store) ListUsers(ctx context.Context) ([]authapi.User, error) {
	if !s.ready() {
		return nil, errors.New("sqlstore: call Init before using Store")
	}
	query := fmt.Sprintf("SELECT id, email, username FROM %s ORDER BY email ASC", s.Table)
	rows, err := s.DB.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []authapi.User
	for rows.Next() {
		var user authapi.User
		if err := rows.Scan(&user.ID, &user.Email, &user.Username); err != nil {
			return nil, err
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

// FindUserByProvider returns the account linked to a provider identity.
func (s *Store) FindUserByProvider(ctx context.Context, provider, subject string) (authapi.User, error) {
	if !s.ready() {
		return authapi.User{}, errors.New("sqlstore: call Init before using Store")
	}
	query := fmt.Sprintf(`SELECT u.id, u.email, u.username, u.password_hash
		FROM %s i JOIN %s u ON u.id = i.user_id
		WHERE i.provider = %s AND i.subject = %s`,
		s.identitiesTable(), s.Table, s.bind(1), s.bind(2))
	var user authapi.User
	err := s.DB.QueryRowContext(ctx, query, provider, subject).Scan(&user.ID, &user.Email, &user.Username, &user.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return authapi.User{}, authapi.ErrIdentityNotFound
	}
	return user, err
}

// LinkProvider links an external provider subject to an existing local user.
func (s *Store) LinkProvider(ctx context.Context, userID, provider, subject string) error {
	if !s.ready() {
		return errors.New("sqlstore: call Init before using Store")
	}
	query := fmt.Sprintf("INSERT INTO %s (provider, subject, user_id) VALUES (%s, %s, %s)",
		s.identitiesTable(), s.bind(1), s.bind(2), s.bind(3))
	_, err := s.DB.ExecContext(ctx, query, provider, subject, userID)
	return err
}

// CreateUserWithProvider creates an account and links its provider identity.
func (s *Store) CreateUserWithProvider(ctx context.Context, email, username, provider, subject string) (authapi.User, error) {
	if !s.ready() {
		return authapi.User{}, errors.New("sqlstore: call Init before using Store")
	}
	id, err := newID()
	if err != nil {
		return authapi.User{}, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return authapi.User{}, err
	}
	defer func() { _ = tx.Rollback() }()
	userQuery := fmt.Sprintf("INSERT INTO %s (id, email, username, password_hash) VALUES (%s, %s, %s, %s)",
		s.Table, s.bind(1), s.bind(2), s.bind(3), s.bind(4))
	if _, err := tx.ExecContext(ctx, userQuery, id, email, username, []byte{}); err != nil {
		if isUniqueViolation(err) {
			return authapi.User{}, fmt.Errorf("%w: %v", authapi.ErrEmailExists, err)
		}
		return authapi.User{}, err
	}
	identityQuery := fmt.Sprintf("INSERT INTO %s (provider, subject, user_id) VALUES (%s, %s, %s)",
		s.identitiesTable(), s.bind(1), s.bind(2), s.bind(3))
	if _, err := tx.ExecContext(ctx, identityQuery, provider, subject, id); err != nil {
		return authapi.User{}, err
	}
	if err := tx.Commit(); err != nil {
		return authapi.User{}, err
	}
	return authapi.User{ID: id, Email: email, Username: username, PasswordHash: []byte{}}, nil
}

// CreatePasswordReset stores a hashed password reset token for a user.
func (s *Store) CreatePasswordReset(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error {
	if !s.ready() {
		return errors.New("sqlstore: call Init before using Store")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	deleteQuery := fmt.Sprintf("DELETE FROM %s WHERE user_id = %s", s.resetsTable(), s.bind(1))
	if _, err := tx.ExecContext(ctx, deleteQuery, userID); err != nil {
		return err
	}
	insertQuery := fmt.Sprintf("INSERT INTO %s (token_hash, user_id, expires_at) VALUES (%s, %s, %s)",
		s.resetsTable(), s.bind(1), s.bind(2), s.bind(3))
	if _, err := tx.ExecContext(ctx, insertQuery, tokenHash, userID, expiresAt.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// ConsumePasswordReset consumes a valid token and returns its account.
func (s *Store) ConsumePasswordReset(ctx context.Context, tokenHash string) (authapi.User, error) {
	if !s.ready() {
		return authapi.User{}, errors.New("sqlstore: call Init before using Store")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return authapi.User{}, err
	}
	defer func() { _ = tx.Rollback() }()
	query := fmt.Sprintf("SELECT user_id, expires_at FROM %s WHERE token_hash = %s", s.resetsTable(), s.bind(1))
	var userID string
	var expiresAt int64
	if err := tx.QueryRowContext(ctx, query, tokenHash).Scan(&userID, &expiresAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return authapi.User{}, authapi.ErrInvalidResetToken
		}
		return authapi.User{}, err
	}
	deleteQuery := fmt.Sprintf("DELETE FROM %s WHERE token_hash = %s", s.resetsTable(), s.bind(1))
	result, err := tx.ExecContext(ctx, deleteQuery, tokenHash)
	if err != nil {
		return authapi.User{}, err
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return authapi.User{}, err
	}
	if deleted != 1 {
		// Another request consumed the same token first.
		return authapi.User{}, authapi.ErrInvalidResetToken
	}
	if err := tx.Commit(); err != nil {
		return authapi.User{}, err
	}
	if time.Now().Unix() >= expiresAt {
		return authapi.User{}, authapi.ErrInvalidResetToken
	}
	userQuery := fmt.Sprintf("SELECT id, email, username, password_hash FROM %s WHERE id = %s", s.Table, s.bind(1))
	var user authapi.User
	if err := s.DB.QueryRowContext(ctx, userQuery, userID).Scan(&user.ID, &user.Email, &user.Username, &user.PasswordHash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return authapi.User{}, authapi.ErrUserNotFound
		}
		return authapi.User{}, err
	}
	return user, nil
}

// UpdatePassword replaces a user's password hash.
func (s *Store) UpdatePassword(ctx context.Context, userID string, passwordHash []byte) error {
	if !s.ready() {
		return errors.New("sqlstore: call Init before using Store")
	}
	query := fmt.Sprintf("UPDATE %s SET password_hash = %s WHERE id = %s", s.Table, s.bind(1), s.bind(2))
	_, err := s.DB.ExecContext(ctx, query, passwordHash, userID)
	return err
}

// CreateSession stores a revocable session and removes expired sessions.
func (s *Store) CreateSession(ctx context.Context, session authapi.Session) error {
	if !s.ready() {
		return errors.New("sqlstore: call Init before using Store")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	prune := fmt.Sprintf("DELETE FROM %s WHERE expires_at <= %s", s.sessionsTable(), s.bind(1))
	if _, err := tx.ExecContext(ctx, prune, time.Now().Unix()); err != nil {
		return err
	}
	insert := fmt.Sprintf("INSERT INTO %s (id, user_id, expires_at) VALUES (%s, %s, %s)",
		s.sessionsTable(), s.bind(1), s.bind(2), s.bind(3))
	if _, err := tx.ExecContext(ctx, insert, session.ID, session.UserID, session.ExpiresAt.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// FindSession returns a live session by ID.
func (s *Store) FindSession(ctx context.Context, id string) (authapi.Session, error) {
	if !s.ready() {
		return authapi.Session{}, errors.New("sqlstore: call Init before using Store")
	}
	query := fmt.Sprintf("SELECT id, user_id, expires_at FROM %s WHERE id = %s AND expires_at > %s",
		s.sessionsTable(), s.bind(1), s.bind(2))
	var session authapi.Session
	var expiresAt int64
	err := s.DB.QueryRowContext(ctx, query, id, time.Now().Unix()).Scan(&session.ID, &session.UserID, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return authapi.Session{}, authapi.ErrSessionNotFound
	}
	if err != nil {
		return authapi.Session{}, err
	}
	session.ExpiresAt = time.Unix(expiresAt, 0)
	return session, nil
}

// DeleteSession revokes one session.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	if !s.ready() {
		return errors.New("sqlstore: call Init before using Store")
	}
	query := fmt.Sprintf("DELETE FROM %s WHERE id = %s", s.sessionsTable(), s.bind(1))
	_, err := s.DB.ExecContext(ctx, query, id)
	return err
}

// DeleteUserSessions revokes every session owned by a user.
func (s *Store) DeleteUserSessions(ctx context.Context, userID string) error {
	if !s.ready() {
		return errors.New("sqlstore: call Init before using Store")
	}
	query := fmt.Sprintf("DELETE FROM %s WHERE user_id = %s", s.sessionsTable(), s.bind(1))
	_, err := s.DB.ExecContext(ctx, query, userID)
	return err
}

func isUniqueViolation(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") ||
		strings.Contains(message, "duplicate entry") ||
		strings.Contains(message, "duplicate key")
}

// sqlitePragmas adds a busy timeout and WAL so concurrent writers wait instead
// of immediately failing with "database is locked".
func sqlitePragmas(dsn string) string {
	if strings.Contains(dsn, "_pragma=busy_timeout") {
		return dsn
	}
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	return dsn + separator + "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
}

func (s *Store) bind(n int) string {
	if s.Dialect == PostgreSQL {
		return fmt.Sprintf("$%d", n)
	}
	return "?"
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
