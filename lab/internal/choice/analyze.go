package choice

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

type Result struct {
	Trial
	offline.Inference
	Action   string `json:"action"`
	Position int    `json:"position"`
	Duration int64  `json:"duration_ms"`
	Failed   bool   `json:"failed"`
}
type Metadata struct {
	Design  string    `json:"design"`
	Model   string    `json:"model"`
	Product string    `json:"product_sha256"`
	Weights string    `json:"weights_sha256"`
	Runtime string    `json:"runtime_sha256"`
	Rows    int       `json:"rows"`
	Threads int       `json:"threads"`
	Started time.Time `json:"started"`
}
type Run struct {
	Metadata
	Results []Result
}

var filename = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func digest(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 64 && err == nil
}
func decodeLine(s *bufio.Scanner, dst any) error {
	if !s.Scan() {
		if err := s.Err(); err != nil {
			return err
		}
		return io.ErrUnexpectedEOF
	}
	d := json.NewDecoder(bytes.NewReader(s.Bytes()))
	d.DisallowUnknownFields()
	if e := d.Decode(dst); e != nil {
		return e
	}
	if e := d.Decode(&struct{}{}); e != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

// Read validates a complete recorded run against separately regenerated
// trial cards. Never turn missing records into negative decisions.
func Read(in io.Reader, cards []Trial) (Run, error) {
	var r Run
	if err := Validate(cards); err != nil {
		return r, err
	}
	s := bufio.NewScanner(in)
	if e := decodeLine(s, &r.Metadata); e != nil {
		return r, e
	}
	if r.Design != "choice-v1" || r.Rows != len(cards) || r.Threads < 1 || r.Threads > 16 || !filename.MatchString(r.Model) || !digest(r.Product) || !digest(r.Runtime) || !digest(r.Weights) || r.Started.IsZero() {
		return r, errors.New("invalid choice-v1 metadata")
	}
	var build string
	for i, t := range cards {
		var row Result
		if e := decodeLine(s, &row); e != nil {
			return r, fmt.Errorf("trial %d: %w", i+1, e)
		}
		t.Prompt = ""
		if row.Trial != t || row.Position != t.Position() || row.Action != t.Action(row.Choice) || row.Duration < 0 {
			return r, fmt.Errorf("trial %d differs from frozen design", i+1)
		}
		if row.Failed {
			if row.Choice != "" || row.Action != "" {
				return r, errors.New("failed trial has a choice")
			}
		} else {
			if row.Action == "" || row.Inference.Prompt <= 0 || row.Produced < 1 || row.Produced > 5 || !filename.MatchString(row.Build) {
				return r, fmt.Errorf("invalid output in trial %d", i+1)
			}
			if build != "" && row.Build != build {
				return r, errors.New("runtime changed mid-run")
			}
			build = row.Build
		}
		r.Results = append(r.Results, row)
	}
	if s.Scan() {
		return r, errors.New("extra trial after final row")
	}
	return r, s.Err()
}

type Counts struct{ View, Batch, Stop, Tokens int }

func (c *Counts) add(r Result) {
	switch r.Action {
	case "view":
		c.View++
	case "batch":
		c.Batch++
	case "stop":
		c.Stop++
	}
	c.Tokens += r.Inference.Prompt
}

type Paired struct {
	N                           int
	D, C                        Counts
	Both, OnlyD, OnlyC, Neither int
}

func (p *Paired) add(d, c Result) {
	p.N++
	p.D.add(d)
	p.C.add(c)
	switch {
	case d.Action == "view" && c.Action == "view":
		p.Both++
	case d.Action == "view":
		p.OnlyD++
	case c.Action == "view":
		p.OnlyC++
	default:
		p.Neither++
	}
}
func (p Paired) Diff() int { return p.D.View - p.C.View }

type Analysis struct {
	All                                                                       Paired
	Position                                                                  [3]Paired
	Batch                                                                     [16]Paired
	Letters                                                                   [3]int
	Missing, Failures, UnequalTokens, Positive, Zero, Negative, MissingBlocks int
	MinDiff, MaxDiff                                                          int
	ConstantActions, CompleteSets                                             int
	Duration                                                                  int64
}

func (r Run) Analyze() Analysis {
	var a Analysis
	var sets [64][]string
	for i := 0; i < len(r.Results); i += 2 {
		d, c := r.Results[i], r.Results[i+1]
		if d.Arm != "D" {
			d, c = c, d
		}
		for j, item := range []Result{d, c} {
			a.Duration += item.Duration
			if item.Failed {
				a.Failures++
				continue
			}
			a.Letters[item.Choice[0]-'A']++
			k := (item.Batch-1)*4 + 2*(item.Lane-1) + j
			sets[k] = append(sets[k], item.Action)
		}
		// Tight extreme bounds use the observed arm even if its partner failed.
		if d.Failed {
			a.MaxDiff++
		} else if d.Action == "view" {
			a.MinDiff++
			a.MaxDiff++
		}
		if c.Failed {
			a.MinDiff--
		} else if c.Action == "view" {
			a.MinDiff--
			a.MaxDiff--
		}
		if d.Failed || c.Failed {
			a.Missing++
			continue
		}
		a.All.add(d, c)
		a.Position[d.Position-1].add(d, c)
		a.Batch[d.Batch-1].add(d, c)
		if d.Inference.Prompt != c.Inference.Prompt {
			a.UnequalTokens++
		}
	}
	for _, s := range sets {
		if len(s) != 6 {
			continue
		}
		a.CompleteSets++
		same := true
		for _, x := range s[1:] {
			if x != s[0] {
				same = false
			}
		}
		if same {
			a.ConstantActions++
		}
	}
	for _, p := range a.Batch {
		switch {
		case p.N == 0:
			a.MissingBlocks++
		case p.Diff() > 0:
			a.Positive++
		case p.Diff() < 0:
			a.Negative++
		default:
			a.Zero++
		}
	}
	return a
}
