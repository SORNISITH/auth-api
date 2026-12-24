package authapi_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/SORNISITH/auth-api/database/sqlstore"
	"github.com/gin-gonic/gin"
)

func TestUserAdmin(t *testing.T) {
	ctx := context.Background()
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: filepath.Join(t.TempDir(), "a.db")})
	m := authapi.New(authapi.Config{Router: gin.New(), Database: store, SessionKey: []byte("0123456789abcdef0123456789abcdef"), SessionMode: authapi.SessionJWT})
	if err := m.Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AdminCreateUser(ctx, "bad", "x", "short"); !errors.Is(err, authapi.ErrInvalidUser) {
		t.Fatalf("invalid accepted: %v", err)
	}
	u, err := m.AdminCreateUser(ctx, "Ann@Example.com", "ann", "password123")
	if err != nil || u.Email != "ann@example.com" || u.PasswordHash != nil {
		t.Fatalf("create: %+v %v", u, err)
	}
	if _, err := m.AdminCreateUser(ctx, "ann@example.com", "ann2", "password123"); !errors.Is(err, authapi.ErrEmailExists) {
		t.Fatalf("dup: %v", err)
	}
	b, _ := m.AdminCreateUser(ctx, "bob@example.com", "bob", "password123")
	if _, err := m.AdminUpdateUser(ctx, u.ID, "bob@example.com", "ann"); !errors.Is(err, authapi.ErrEmailExists) {
		t.Fatalf("update dup: %v", err)
	}
	if _, err := m.AdminUpdateUser(ctx, u.ID, "anne@example.com", "anne"); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.FindUserByID(ctx, u.ID); got.Email != "anne@example.com" || got.Username != "anne" {
		t.Fatalf("not updated: %+v", got)
	}
	old, err := store.CreateUser(ctx, "old@example.com", "Old Name", []byte("hash"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.AdminUpdateUser(ctx, old.ID, "old2@example.com", "Old Name"); err != nil {
		t.Fatalf("unchanged old name refused: %v", err)
	}
	if _, err := m.AdminUpdateUser(ctx, old.ID, "old2@example.com", "New Name"); !errors.Is(err, authapi.ErrInvalidUser) {
		t.Fatalf("bad new name accepted: %v", err)
	}
	_ = m.AdminDeleteUser(ctx, old.ID)
	if err := m.AdminSetPassword(ctx, u.ID, "newpassword1"); err != nil {
		t.Fatal(err)
	}
	deleted := ""
	m.OnDelete = func(context.Context, authapi.User) error { return authapi.DeleteRefused("not yet") }
	if err := m.AdminDeleteUser(ctx, b.ID); err != authapi.DeleteRefused("not yet") {
		t.Fatalf("OnDelete did not stop it: %v", err)
	}
	if _, err := store.FindUserByID(ctx, b.ID); err != nil {
		t.Fatalf("refused, but deleted: %v", err)
	}
	m.OnDelete = func(_ context.Context, user authapi.User) error { deleted = user.Email; return nil }
	if err := m.AdminDeleteUser(ctx, b.ID); err != nil || deleted != "bob@example.com" {
		t.Fatal(err, deleted)
	}
	if err := m.AdminDeleteUser(ctx, b.ID); !errors.Is(err, authapi.ErrUserNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	if _, err := m.AdminUpdateUser(ctx, "missing", "z@example.com", "zed"); !errors.Is(err, authapi.ErrUserNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	users, _ := m.AdminListUsers(ctx)
	if len(users) != 1 {
		t.Fatalf("users = %d", len(users))
	}
}
