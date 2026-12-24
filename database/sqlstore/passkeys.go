package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	authapi "github.com/SORNISITH/auth-api"
)

var _ authapi.PasskeyStore = (*Store)(nil)

// passkeysTable [Private]: returns the passkeys table name.
func (s *Store) passkeysTable() string { return s.Table + "_passkeys" }

// challengesTable [Private]: returns the used passkey challenges table name.
func (s *Store) challengesTable() string { return s.Table + "_passkey_challenges" }

// createPasskeyTables [Private]: creates the passkey tables.
func (s *Store) createPasskeyTables(ctx context.Context, blobType string) error {
	for _, query := range []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		user_id VARCHAR(32) NOT NULL,
		id VARCHAR(64) NOT NULL UNIQUE,
		name VARCHAR(50) NOT NULL,
		data %s NOT NULL,
		created_at BIGINT NOT NULL,
		PRIMARY KEY (user_id, id)
	)`, s.passkeysTable(), blobType),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		id VARCHAR(64) PRIMARY KEY,
		expires_at BIGINT NOT NULL
	)`, s.challengesTable()),
	} {
		if _, err := s.DB.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	return nil
}

// exec [Private]: runs one statement.
func (s *Store) exec(ctx context.Context, query string, args ...any) error {
	if !s.ready() {
		return errors.New("sqlstore: call Init before using Store")
	}
	_, err := s.DB.ExecContext(ctx, query, args...)
	return err
}

// CreatePasskey [Public]: saves a new passkey.
func (s *Store) CreatePasskey(ctx context.Context, p authapi.Passkey) error {
	return s.exec(ctx, fmt.Sprintf("INSERT INTO %s (user_id, id, name, data, created_at) VALUES (%s, %s, %s, %s, %s)",
		s.passkeysTable(), s.bind(1), s.bind(2), s.bind(3), s.bind(4), s.bind(5)), p.UserID, p.ID, p.Name, p.Data, p.CreatedAt.Unix())
}

// ListPasskeys [Public]: returns the passkeys of a user, oldest first.
func (s *Store) ListPasskeys(ctx context.Context, userID string) ([]authapi.Passkey, error) {
	if !s.ready() {
		return nil, errors.New("sqlstore: call Init before using Store")
	}
	rows, err := s.DB.QueryContext(ctx, fmt.Sprintf("SELECT id, user_id, name, data, created_at FROM %s WHERE user_id = %s ORDER BY created_at, id", s.passkeysTable(), s.bind(1)), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []authapi.Passkey
	for rows.Next() {
		var p authapi.Passkey
		var created int64
		if err := rows.Scan(&p.ID, &p.UserID, &p.Name, &p.Data, &created); err != nil {
			return nil, err
		}
		p.CreatedAt = time.Unix(created, 0)
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdatePasskey [Public]: saves the new counter of a passkey.
func (s *Store) UpdatePasskey(ctx context.Context, id string, data []byte) error {
	return s.exec(ctx, fmt.Sprintf("UPDATE %s SET data = %s WHERE id = %s", s.passkeysTable(), s.bind(1), s.bind(2)), data, id)
}

// DeletePasskey [Public]: deletes one passkey of a user.
func (s *Store) DeletePasskey(ctx context.Context, userID, id string) error {
	return s.exec(ctx, fmt.Sprintf("DELETE FROM %s WHERE user_id = %s AND id = %s", s.passkeysTable(), s.bind(1), s.bind(2)), userID, id)
}

// DeleteUserPasskeys [Public]: deletes every passkey of a user.
func (s *Store) DeleteUserPasskeys(ctx context.Context, userID string) error {
	return s.exec(ctx, fmt.Sprintf("DELETE FROM %s WHERE user_id = %s", s.passkeysTable(), s.bind(1)), userID)
}

// UsePasskeyChallenge [Public]: saves a used challenge, false when it was used before.
func (s *Store) UsePasskeyChallenge(ctx context.Context, id string, expiresAt time.Time) (bool, error) {
	if err := s.exec(ctx, fmt.Sprintf("DELETE FROM %s WHERE expires_at < %s", s.challengesTable(), s.bind(1)), time.Now().Unix()); err != nil {
		return false, err
	}
	err := s.exec(ctx, fmt.Sprintf("INSERT INTO %s (id, expires_at) VALUES (%s, %s)", s.challengesTable(), s.bind(1), s.bind(2)), id, expiresAt.Unix())
	if err != nil && isUniqueViolation(err) {
		return false, nil
	}
	return err == nil, err
}
