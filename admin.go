package authapi

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
)

var ErrInvalidUser = errors.New("auth-api: valid email, username 3-30 letters, numbers or dash, password 8-1024 bytes required")
var ErrNotSupported = errors.New("auth-api: store does not support this operation")

// UserAdmin [Interface]: manages user accounts.
type UserAdmin interface {
	AdminListUsers(ctx context.Context) ([]User, error)
	AdminCreateUser(ctx context.Context, email, username, password string) (User, error)
	AdminUpdateUser(ctx context.Context, id, email, username string) (User, error)
	AdminSetPassword(ctx context.Context, id, password string) error
	AdminDeleteUser(ctx context.Context, id string) error
}

var _ UserAdmin = (*Module)(nil)

// AdminListUsers [Public]: returns all users.
func (m *Module) AdminListUsers(ctx context.Context) ([]User, error) {
	store, ok := m.Database.(interface {
		ListUsers(context.Context) ([]User, error)
	})
	if !ok {
		return nil, ErrNotSupported
	}
	users, err := store.ListUsers(ctx)
	for i := range users {
		users[i].PasswordHash = nil
	}
	return users, err
}

// AdminCreateUser [Public]: creates a user with a password.
func (m *Module) AdminCreateUser(ctx context.Context, email, username, password string) (User, error) {
	email, username = normalizedEmail(email), strings.TrimSpace(username)
	if !validEmail(email) || !validName(username) || !validPassword(password) {
		return User{}, ErrInvalidUser
	}
	hash, err := hashPassword(password)
	if err != nil {
		return User{}, err
	}
	user, err := m.Database.CreateUser(ctx, email, username, hash)
	user.PasswordHash = nil
	return user, err
}

// AdminUpdateUser [Public]: changes the email and username of a user.
func (m *Module) AdminUpdateUser(ctx context.Context, id, email, username string) (User, error) {
	email, username = normalizedEmail(email), strings.TrimSpace(username)
	if !validEmail(email) || !validName(username) && !m.keepsName(ctx, id, username) {
		return User{}, ErrInvalidUser
	}
	store, ok := m.Database.(interface {
		UpdateUser(context.Context, string, string, string) error
	})
	if !ok {
		return User{}, ErrNotSupported
	}
	if err := store.UpdateUser(ctx, id, email, username); err != nil {
		return User{}, err
	}
	return User{ID: id, Email: email, Username: username}, nil
}

// keepsName [Private]: reports whether the username is unchanged.
func (m *Module) keepsName(ctx context.Context, id, username string) bool {
	store, ok := m.Database.(interface {
		FindUserByID(context.Context, string) (User, error)
	})
	if !ok {
		return false
	}
	user, err := store.FindUserByID(ctx, id)
	return err == nil && user.Username == username
}

// AdminSetPassword [Public]: sets a password, removes the passkeys and signs the user out everywhere.
func (m *Module) AdminSetPassword(ctx context.Context, id, password string) error {
	if !validPassword(password) {
		return ErrInvalidUser
	}
	store, ok := m.Database.(interface {
		UpdatePassword(context.Context, string, []byte) error
	})
	if !ok {
		return ErrNotSupported
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	if err := m.forgetPasskeys(ctx, id); err != nil {
		return err
	}
	if err := store.UpdatePassword(ctx, id, hash); err != nil {
		return err
	}
	return m.revokeUserSessions(ctx, id)
}

// AdminPasswordLink [Public]: makes a link that works once, there the user chooses a password; older links of the user stop working.
func (m *Module) AdminPasswordLink(ctx context.Context, email string, lifetime time.Duration) (string, error) {
	store, ok := m.Database.(PasswordResetStore)
	if !ok {
		return "", ErrNotSupported
	}
	base := strings.TrimRight(strings.TrimSpace(m.PublicBaseURL), "/")
	if base == "" {
		return "", errors.New("auth-api: PublicBaseURL is required for password links")
	}
	msg, err := m.createReset(ctx, store, normalizedEmail(email), base, lifetime)
	return msg.Link, err
}

// AdminDeleteUser [Public]: runs OnDelete, then deletes a user and their sessions.
func (m *Module) AdminDeleteUser(ctx context.Context, id string) error {
	store, ok := m.Database.(interface {
		FindUserByID(context.Context, string) (User, error)
		DeleteUser(context.Context, string) error
	})
	if !ok {
		return ErrNotSupported
	}
	user, err := store.FindUserByID(ctx, id)
	if err != nil {
		return err
	}
	// Finishes when the admin closes the page, so nothing is half deleted.
	ctx = context.WithoutCancel(ctx)
	if m.OnDelete != nil {
		if err := m.OnDelete(ctx, user); err != nil {
			return err
		}
	}
	if err := m.forgetPasskeys(ctx, id); err != nil {
		return err
	}
	return store.DeleteUser(ctx, id)
}

// revokeUserSessions [Private]: deletes all sessions of a user.
func (m *Module) revokeUserSessions(ctx context.Context, id string) error {
	if store, ok := m.Database.(interface {
		DeleteUserSessions(context.Context, string) error
	}); ok {
		return store.DeleteUserSessions(ctx, id)
	}
	return nil
}

// usernamePattern [Private]: allowed username format.
var usernamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{2,29}$`)

// validName [Private]: checks the username format.
func validName(username string) bool { return usernamePattern.MatchString(username) }

// validPassword [Private]: checks the password length.
func validPassword(password string) bool {
	return len(password) >= 8 && len(password) <= maxPasswordLength
}
