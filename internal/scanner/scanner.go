// Package scanner holds the core scanning logic.
package scanner

import (
	"context"
	"errors"
	"fmt"
)

// Options configures a Scanner.
type Options struct {
	Verbose bool
}

// Finding is a single result reported by a scan.
type Finding struct {
	Target   string
	Severity string
	Message  string
}

func (f Finding) String() string {
	return fmt.Sprintf("[%s] %s: %s", f.Severity, f.Target, f.Message)
}

// Scanner runs scans against targets.
type Scanner struct {
	opts Options
}

// New returns a Scanner with the given options.
func New(opts Options) *Scanner {
	return &Scanner{opts: opts}
}

// Scan inspects target and returns any findings.
func (s *Scanner) Scan(ctx context.Context, target string) ([]Finding, error) {
	if target == "" {
		return nil, errors.New("target must not be empty")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// TODO: implement scanning.
	return nil, nil
}
