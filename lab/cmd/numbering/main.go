// Command numbering exercises a trusted local adapter with fixed synthetic
// examples. It does not accept customer inputs or connect to a service.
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
	adapter := flag.String("adapter", filepath.Join("..", "bin", name), "trusted local adapter")
	check := flag.Bool("check", false, "recompute and compare with both reports under lab/results")
	save := flag.String("save-csv", "", "save per-condition CSV")
	id := flag.String("sample", "", "only print one fixed input (1–360, twin-one, twin-two, transfer)")
	mode := flag.String("mode", "local", "sample type: local, part, unique, hidden")
	flag.Parse()
	if flag.NArg() != 0 || *check && *save != "" || *id != "" && (*check || *save != "") || *id == "" && *mode != "local" {
		return errors.New("unexpected or incompatible arguments")
	}
	if *id != "" {
		data, e := sample(*id, *mode)
		if e != nil {
			return e
		}
		_, e = os.Stdout.Write(data)
		return e
	}
	exe, e := filepath.Abs(*adapter)
	if e != nil {
		return e
	}
	initial, e := os.ReadFile(exe)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	raw, e := exec.CommandContext(ctx, exe, "-version").Output()
	if e != nil {
		return e
	}
	version := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(version, "Ouroboros Adapt v") || strings.ContainsAny(version, "\r\n") {
		return errors.New("unexpected version")
	}
	s, e := evaluate(ctx, exe)
	if e != nil {
		return e
	}
	last, e := os.ReadFile(exe)
	if e != nil || !bytes.Equal(initial, last) {
		return errors.New("adapter changed while measuring")
	}
	table, e := records(s.rows)
	if e != nil {
		return e
	}
	md := report(s, version, table)
	if *check {
		for _, x := range []struct {
			path string
			data []byte
		}{{"results/numbering.csv", table}, {"results/numbering.md", md}} {
			want, e := os.ReadFile(x.path)
			if e != nil {
				return e
			}
			if !bytes.Equal(x.data, want) {
				return fmt.Errorf("%s differs", x.path)
			}
		}
	} else {
		if *save != "" {
			if e = os.WriteFile(*save, table, 0600); e != nil {
				return e
			}
		}
		if _, e = os.Stdout.Write(md); e != nil {
			return e
		}
	}
	if !s.passed() {
		return errors.New("one or more numbering conditions or controls failed")
	}
	if *check {
		fmt.Printf("OK numbering.csv + numbering.md (%d conditions, %d imports)\n", len(s.rows), s.calls)
	}
	return nil
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
