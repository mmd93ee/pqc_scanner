// Command pqc_scanner scans a target for cryptography that is not
// post-quantum safe.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/mmd93ee/pqc_scanner/internal/scanner"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("pqc_scanner", flag.ContinueOnError)
	showVersion := fs.Bool("version", false, "print version and exit")
	verbose := fs.Bool("v", false, "verbose output")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: pqc_scanner [flags] <target>\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return fmt.Errorf("expected exactly one target, got %d", fs.NArg())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	s := scanner.New(scanner.Options{Verbose: *verbose})
	findings, err := s.Scan(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	for _, f := range findings {
		fmt.Println(f)
	}
	return nil
}
