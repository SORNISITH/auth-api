package authapi

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCloseWaitsForResetMessages(t *testing.T) {
	m := New(Config{})
	release := make(chan struct{})
	m.sending.Go(func() { <-release })
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := m.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("did not wait: %v", err)
	}
	close(release)
	if err := m.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}
