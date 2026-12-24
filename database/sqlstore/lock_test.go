package sqlstore

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	authapi "github.com/SORNISITH/auth-api"
)

func TestParallelRevokesDoNotFail(t *testing.T) {
	ctx := context.Background()
	s := New(Config{Dialect: SQLite, DSN: filepath.Join(t.TempDir(), "a.db")})
	if err := s.Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const n = 40
	for i := range n {
		id := fmt.Sprint(i)
		if err := s.CreateSessionWithRefresh(ctx, authapi.Session{ID: id, UserID: "u", ExpiresAt: time.Now().Add(time.Hour)}, "h"+id); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if err := s.RevokeRefreshToken(ctx, fmt.Sprintf("h%d", i)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}
