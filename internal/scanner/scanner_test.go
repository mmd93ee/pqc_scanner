package scanner

import (
	"context"
	"testing"
)

func TestScanEmptyTarget(t *testing.T) {
	if _, err := New(Options{}).Scan(context.Background(), ""); err == nil {
		t.Fatal("expected error for empty target")
	}
}

func TestScanCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New(Options{}).Scan(ctx, "example"); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}
