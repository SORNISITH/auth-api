// Package sqlstore adapts database/sql connections for auth-api.
// Import and register your chosen driver in the application, or use the
// default SQLite configuration with Config + New for zero-setup auto migration.
package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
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

// Config configures Store using the shared Config -> New(config) -> Init() pattern.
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

// Init opens the default connection when DB is nil and runs AutoMigrate unless
// SkipAutoMigrate is set. It creates the default SQLite database file when
// using the default configuration.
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
		db, err := sql.Open(driverName, dsn)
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

// AutoMigrate creates the users, external identities, and password reset tables.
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
	_, err := s.DB.ExecContext(ctx, resetsQuery)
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

// FindUserByProvider returns the local account linked to an external provider
// subject, implementing authapi.ExternalIdentityStore.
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

// CreateUserWithProvider creates a passwordless local account and links it to
// an external provider subject in one transaction.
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

// ConsumePasswordReset validates and deletes a reset token, returning its user.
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
	if _, err := tx.ExecContext(ctx, deleteQuery, tokenHash); err != nil {
		return authapi.User{}, err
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
