// Command fitmatrix compares a trusted local adapter with independent
// synthetic labels. It opens no listeners and accepts no customer input.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func run() error {
	name := "adapt"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	adapter := flag.String("adapter", filepath.Join("..", "bin", name), "trusted local adapt executable")
	check := flag.Bool("check", false, "recompute both checked-in reports from lab/")
	save := flag.String("save-csv", "", "save per-input CSV plus print the Markdown report")
	sample := flag.String("sample", "", "print one synthetic input by id without running the adapter")
	mode := flag.String("mode", "csv", "sample encoding: "+strings.Join(modes, ", "))
	flag.Parse()
	if flag.NArg() != 0 || *check && *save != "" || *sample != "" && (*check || *save != "") || *sample == "" && *mode != "csv" {
		return errors.New("unexpected or incompatible arguments")
	}
	if *sample != "" {
		for _, x := range cases() {
			if *sample != x.id {
				continue
			}
			b, _, e := x.source.encode(*mode)
			if e != nil {
				return e
			}
			_, e = os.Stdout.Write(b)
			return e
		}
		return errors.New("unknown sample id")
	}
	exe, e := filepath.Abs(*adapter)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	raw, e := exec.CommandContext(ctx, exe, "-version").Output()
	if e != nil {
		return e
	}
	version := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(version, "Ouroboros Adapt v") || strings.ContainsAny(version, "\r\n") {
		return errors.New("unexpected adapter version")
	}
	// Keep the platform-specific executable digest out of the portable
	// results, but reject a replacement while the suite is running.
	initial, e := os.ReadFile(exe)
	if e != nil {
		return e
	}
	rows, e := evaluate(ctx, exe)
	if e != nil {
		return e
	}
	last, e := os.ReadFile(exe)
	if e != nil || !bytes.Equal(initial, last) {
		return errors.New("adapter changed during the run")
	}
	csvData, e := records(rows)
	if e != nil {
		return e
	}
	md, n := report(rows, csvData, version)
	if *check {
		for _, file := range []struct {
			path string
			data []byte
		}{{"results/fitmatrix.csv", csvData}, {"results/fitmatrix.md", md}} {
			b, e := os.ReadFile(file.path)
			if e != nil {
				return e
			}
			if !bytes.Equal(file.data, b) {
				return fmt.Errorf("%s differs, %d cases with mismatches", file.path, n)
			}
		}
	} else {
		if *save != "" {
			if e = os.WriteFile(*save, csvData, 0600); e != nil {
				return e
			}
		}
		if _, e = os.Stdout.Write(md); e != nil {
			return e
		}
	}
	if n > 0 {
		return fmt.Errorf("%d cases disagree with the labels or artifact checks", n)
	}
	if *check {
		fmt.Printf("OK fitmatrix.csv + fitmatrix.md (%d imports)\n", len(rows))
	}
	return nil
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
