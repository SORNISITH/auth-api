package sqlstore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	authapi "github.com/SORNISITH/auth-api"
)

func TestInitAutoMigrateAndReset(t *testing.T) {
	ctx := context.Background()
	store := New(Config{
		Dialect: SQLite,
		DSN:     filepath.Join(t.TempDir(), "auth.db"),
	})
	if err := store.Init(ctx); err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = store.Close() }()

	user, err := store.CreateUser(ctx, "user@example.com", "user", []byte("hash"))
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := store.CreatePasswordReset(ctx, user.ID, "token-hash", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreatePasswordReset: %v", err)
	}
	got, err := store.ConsumePasswordReset(ctx, "token-hash")
	if err != nil {
		t.Fatalf("ConsumePasswordReset: %v", err)
	}
	if got.ID != user.ID || got.Email != user.Email {
		t.Fatalf("unexpected user: %+v", got)
	}
	if _, err := store.ConsumePasswordReset(ctx, "token-hash"); !errors.Is(err, authapi.ErrInvalidResetToken) {
		t.Fatalf("reused reset token error = %v, want ErrInvalidResetToken", err)
	}
	if err := store.UpdatePassword(ctx, user.ID, []byte("new-hash")); err != nil {
		t.Fatalf("UpdatePassword: %v", err)
	}
	updated, err := store.FindUserByEmail(ctx, "user@example.com")
	if err != nil || string(updated.PasswordHash) != "new-hash" {
		t.Fatalf("updated user = %+v, err = %v", updated, err)
	}
}

func TestSessionsRoundTripAndRevoke(t *testing.T) {
	ctx := context.Background()
	store := New(Config{Dialect: SQLite, DSN: filepath.Join(t.TempDir(), "sessions.db")})
	if err := store.Init(ctx); err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = store.Close() }()

	user, err := store.CreateUser(ctx, "session@example.com", "session", []byte("hash"))
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	session := authapi.Session{ID: "session-id", UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}
	if err := store.CreateSession(ctx, session); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	found, err := store.FindSession(ctx, session.ID)
	if err != nil || found.UserID != user.ID {
		t.Fatalf("FindSession = %+v, err = %v", found, err)
	}
	if err := store.DeleteUserSessions(ctx, user.ID); err != nil {
		t.Fatalf("DeleteUserSessions: %v", err)
	}
	if _, err := store.FindSession(ctx, session.ID); !errors.Is(err, authapi.ErrSessionNotFound) {
		t.Fatalf("FindSession after revoke error = %v, want ErrSessionNotFound", err)
	}
}

func TestConsumePasswordResetIsSingleUseConcurrently(t *testing.T) {
	ctx := context.Background()
	store := New(Config{Dialect: SQLite, DSN: filepath.Join(t.TempDir(), "race.db")})
	if err := store.Init(ctx); err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = store.Close() }()

	user, err := store.CreateUser(ctx, "race@example.com", "race", []byte("hash"))
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := store.CreatePasswordReset(ctx, user.ID, "race-token", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreatePasswordReset: %v", err)
	}

	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, err := store.ConsumePasswordReset(ctx, "race-token")
			results <- err
		}()
	}
	successes := 0
	for i := 0; i < 2; i++ {
		if err := <-results; err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent consume successes = %d, want 1", successes)
	}
}

func TestSkipAutoMigrate(t *testing.T) {
	ctx := context.Background()
	store := New(Config{
		Dialect:         SQLite,
		DSN:             filepath.Join(t.TempDir(), "manual.db"),
		SkipAutoMigrate: true,
	})
	if err := store.Init(ctx); err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = store.Close() }()
	if _, err := store.CreateUser(ctx, "user@example.com", "user", []byte("hash")); err == nil {
		t.Fatal("expected CreateUser to fail before AutoMigrate")
	}
	if err := store.AutoMigrate(ctx); err != nil {
		t.Fatalf("AutoMigrate: %v", err)
	}
	if _, err := store.CreateUser(ctx, "user@example.com", "user", []byte("hash")); err != nil {
		t.Fatalf("CreateUser after AutoMigrate: %v", err)
	}
}

func TestFindUserByIDAndListUsers(t *testing.T) {
	ctx := context.Background()
	store := New(Config{Dialect: SQLite, DSN: filepath.Join(t.TempDir(), "users.db")})
	if err := store.Init(ctx); err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer func() { _ = store.Close() }()

	u2, err := store.CreateUser(ctx, "bob@example.com", "bob", []byte("hash2"))
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	u1, err := store.CreateUser(ctx, "alice@example.com", "alice", []byte("hash1"))
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}

	found, err := store.FindUserByID(ctx, u1.ID)
	if err != nil || found.Email != "alice@example.com" {
		t.Fatalf("FindUserByID = %+v, err = %v", found, err)
	}
	if _, err := store.FindUserByID(ctx, "missing"); !errors.Is(err, authapi.ErrUserNotFound) {
		t.Fatalf("FindUserByID missing error = %v, want ErrUserNotFound", err)
	}

	users, err := store.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 2 || users[0].ID != u1.ID || users[1].ID != u2.ID {
		t.Fatalf("ListUsers = %+v, want [alice bob]", users)
	}
}
