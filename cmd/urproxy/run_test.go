package main

import (
	"context"
	"testing"
	"time"
)

func TestCreateLimiter(t *testing.T) {
	l := newCreateLimiter(2)
	l.window = 80 * time.Millisecond
	ctx := context.Background()
	start := time.Now()
	if err := l.WaitAndReserve(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := l.WaitAndReserve(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := l.WaitAndReserve(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("third reservation did not wait: %s", elapsed)
	}
}
