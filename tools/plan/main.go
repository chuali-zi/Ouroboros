//go:build !js || !wasm

// Command plan checks the cost of reconciling each ticket independently.
// Only inventory.per_check varies. The tool never runs an external client.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func scenario(path string) ([]byte, error) {
	if path == "" {
		return config.Workshop, nil
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > scene.MaxConfigBytes {
		return nil, errors.New("expected a regular scenario file of at most 32 KiB")
	}
	return io.ReadAll(io.LimitReader(f, scene.MaxConfigBytes+1))
}

func plan(o options) (report, error) {
	if err := o.validate(); err != nil {
		return report{}, err
	}
	raw, err := scenario(o.file)
	if err != nil {
		return report{}, err
	}
	s, err := prepare(o, raw)
	if err != nil {
		return report{}, err
	}
	for {
		done, err := s.advance(s.count)
		if err != nil {
			return report{}, err
		}
		if done {
			return s.report, nil
		}
	}
}

func save(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_EXCL|os.O_CREATE, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	e = errors.Join(e, f.Close())
	if e != nil {
		_ = os.Remove(path)
	}
	return e
}

var errInfeasible = errors.New("no feasible candidate for the requested bounds")

func run(o options, w io.Writer) error {
	r, e := plan(o)
	if e != nil {
		return e
	}
	if o.format == "csv" {
		e = r.csv(w)
	} else {
		e = r.markdown(w)
	}
	if e != nil {
		return e
	}
	if o.roots > 0 && r.selected == nil {
		return errInfeasible
	}
	if o.out != "" {
		return save(o.out, r.profile)
	}
	return nil
}

func main() {
	o := options{limits: engine.Defaults()}
	flag.StringVar(&o.file, "scenario", "", "original JSON file (default workshop)")
	flag.IntVar(&o.rounds, "min-rounds", 0, "minimum rounds with a positive count change")
	flag.IntVar(&o.roots, "min-roots", 0, "minimum number of original tickets meeting that target")
	flag.IntVar(&o.limits.Steps, "steps", o.limits.Steps, "per-session step ceiling")
	flag.IntVar(&o.limits.Writes, "writes", o.limits.Writes, "per-session write ceiling")
	flag.IntVar(&o.limits.Bytes, "bytes", o.limits.Bytes, "per-session successful JSON byte ceiling")
	flag.StringVar(&o.format, "format", "md", "md or csv")
	flag.StringVar(&o.out, "out", "", "write an eligible profile to a new file only")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if e := run(o, os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		if errors.Is(e, errInfeasible) {
			os.Exit(3)
		}
		os.Exit(1)
	}
}
