// Command rotcheck drives the two local CLIs using only pinned synthetic data.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

func compare(path string, got []byte) error {
	expected, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(expected, got) {
		return fmt.Errorf("%s differs (stored SHA-256 %s, measured %s)", path, digest(expected), digest(got))
	}
	return nil
}

func run() error {
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	adapter := flag.String("adapter", filepath.Join("..", "bin", "adapt"+suffix), "path to trusted local adapt CLI")
	binary := flag.String("binary", filepath.Join("..", "bin", "rotation"+suffix), "path to trusted local rotation CLI")
	check := flag.Bool("check", false, "recompute and compare both committed reports")
	save := flag.String("save-csv", "", "write paired observations to this file")
	flag.Parse()
	if flag.NArg() != 0 || (*check && *save != "") {
		return errors.New("no positional inputs allowed, use -check or -save-csv separately")
	}
	for _, path := range []*string{adapter, binary} {
		abs, err := filepath.Abs(*path)
		if err != nil {
			return err
		}
		*path = abs
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s, err := collect(ctx, *adapter, *binary)
	if err != nil {
		return err
	}
	table, err := records(s.pairTable)
	if err != nil {
		return err
	}
	md := report(s, table)
	if *check {
		if err := compare(filepath.Join("results", "rotcheck.csv"), table); err != nil {
			return err
		}
		if err := compare(filepath.Join("results", "rotcheck.md"), md); err != nil {
			return err
		}
		fmt.Printf("rotcheck OK (%d scenarios, %d slots, %d paired trials, %d long-run decisions)\n", len(s.cases), s.slots, len(s.pairTable), steps*len(modes)*len(s.cases))
		return nil
	}
	if *save != "" {
		if err := os.WriteFile(*save, table, 0600); err != nil {
			return err
		}
	}
	_, err = os.Stdout.Write(md)
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "rotcheck:", err)
		os.Exit(1)
	}
}
