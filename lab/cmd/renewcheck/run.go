package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
)

type pair struct {
	From, To int
	Verdict  string
	Changes  []string
}
type report struct {
	Schema, Status, Source string
	Exportable             *bool
	Quality                *struct {
		Load  *bool `json:"missing_load"`
		Shift *bool `json:"missing_shift"`
	}
	Reasons       []string
	Before, After []flow
	Matches       []pair
	OldHash       string `json:"baseline_sha256"`
	NewHash       string `json:"candidate_sha256"`
}

type row struct {
	trial
	source, statusGot, linksGot, qualityGot string
	code                                    int
	written, unchanged                      bool
	result                                  report
	problems                                []string
}

func (r *row) verify(ok bool, reason string) {
	if !ok {
		r.problems = append(r.problems, reason)
	}
}

func (r *row) audit(p report, old, new batch, strict bool) {
	r.result = p
	r.statusGot = p.Status
	r.verify(p.Schema == "ouroboros-renew-v1", "schema")
	r.verify(p.Exportable != nil && *p.Exportable == (r.status != "review"), "exportable")
	r.verify((len(p.Reasons) > 0) == (r.status == "review"), "hold reasons")
	r.verify((p.Source == "events" && strict) || (p.Source == "adapter" && !strict), "source")
	r.verify(p.OldHash == old.digest && p.NewHash == new.digest, "batch hashes")
	r.verify(reflect.DeepEqual(p.Before, append([]flow{}, old.flows...)), "old control pairs")
	r.verify(reflect.DeepEqual(p.After, new.flows), "new control pairs")
	r.qualityGot = "-"
	if q := p.Quality; q != nil {
		switch {
		case q.Load == nil || q.Shift == nil:
			r.qualityGot = "incomplete"
		case *q.Load && *q.Shift:
			r.qualityGot = "both"
		case *q.Load:
			r.qualityGot = "load"
		case *q.Shift:
			r.qualityGot = "shift"
		default:
			r.qualityGot = "ok"
		}
	}
	r.verify(r.qualityGot == r.quality, "event quality")
	text := strings.Join(p.Reasons, " ")
	var links []string
	for _, m := range p.Matches {
		text += " " + strings.Join(m.Changes, " ")
		link := fmt.Sprintf("%d>%d:%s", m.From, m.To, m.Verdict)
		if m.From < 0 || m.To < 0 || m.From > len(p.Before) || m.To > len(p.After) || m.From+m.To == 0 {
			r.verify(false, "bad link index")
		} else if m.From != 0 && m.To != 0 {
			a, b := p.Before[m.From-1], p.After[m.To-1]
			d := ""
			if a.ScenarioHash != b.ScenarioHash {
				d += "S"
			}
			if a.ReviewHash != b.ReviewHash {
				d += "R"
			}
			if d == "" {
				d = "="
			}
			link += "/" + d
		}
		links = append(links, link)
	}
	r.linksGot = strings.Join(links, " ")
	r.verify(r.linksGot == r.links, "pair relationships")
	for _, term := range strings.Split(r.evidence, "+") {
		r.verify(strings.Contains(text, term), "evidence "+term)
	}
}

func launch(ctx context.Context, dir, bin, stdin string, args ...string) (code int, out, diagnostic string, err error) {
	c, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	cmd := exec.CommandContext(c, bin, args...)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	e := cmd.Run()
	if c.Err() != nil {
		return -1, "", "", c.Err()
	}
	var nonzero *exec.ExitError
	if e != nil && !errors.As(e, &nonzero) {
		return -1, "", "", e
	}
	return cmd.ProcessState.ExitCode(), stdout.String(), stderr.String(), nil
}

type suite struct {
	root, adapter, binary string
	book                  map[string]sample
	controls              map[string]batch
}

func (s *suite) baseline(ctx context.Context, name string, variant int) (batch, error) {
	if name == "" {
		return batch{}, nil
	}
	key := name + "-" + strconv.Itoa(variant)
	if b, ok := s.controls[key]; ok {
		return b, nil
	}
	x := s.book[name]
	dir := filepath.Join(s.root, "control-"+key)
	code, _, stderr, err := launch(ctx, s.root, s.adapter, x.reference, "-input", "-", "-variant", strconv.Itoa(variant), "-out", dir)
	if err != nil {
		return batch{}, err
	}
	if code != 0 || stderr != "" {
		return batch{}, fmt.Errorf("control %s failed with code %d", key, code)
	}
	b, err := control(dir, x, variant)
	if err != nil {
		return batch{}, fmt.Errorf("%s: %w", key, err)
	}
	s.controls[key] = b
	return b, nil
}

func (s *suite) measure(ctx context.Context, t trial) (row, error) {
	r := row{trial: t, qualityGot: "-"}
	if err := t.validate(s.book); err != nil {
		return r, err
	}
	oldVariant, request, nextVariant := t.variants()
	old, e := s.baseline(ctx, t.old, oldVariant)
	if e != nil {
		return r, e
	}
	var next batch
	if t.status != "invalid" {
		next, e = s.baseline(ctx, t.next, nextVariant)
		if e != nil {
			return r, e
		}
	}
	dir := filepath.Join(s.root, t.id)
	if e = os.Mkdir(dir, 0700); e != nil {
		return r, e
	}
	dst := filepath.Join(dir, "new")
	x := s.book[t.next]
	r.source = "adapter"
	if x.events {
		r.source = "events"
	}
	args := []string{"-json", "-input", "-"}
	if t.old != "" {
		origin, err := readTree(old.path)
		if err != nil || !origin.equal(old.tree) {
			return r, errors.New("baseline changed before use")
		}
		base, anchor := old.path, old.digest
		if t.mode == "detached" {
			args = append(args, "-base", filepath.Join(base, "flow-01"))
		} else {
			if t.mode == "wrong-anchor" {
				anchor = strings.Repeat("0", 64)
			}
			args = append(args, "-base", base, "-expect", anchor)
		}
	}
	if t.mode != "preview" {
		args = append(args, "-out", dst)
	}
	if request != 0 {
		args = append(args, "-variant", strconv.Itoa(request))
	}
	if x.events {
		args = append(args, "-events")
	}
	code, out, diag, err := launch(ctx, dir, s.binary, x.input, args...)
	if err != nil {
		return r, err
	}
	r.code = code
	r.verify(!containsSource(out+diag), "source marker")
	if t.old != "" {
		after, err := readTree(old.path)
		r.unchanged = err == nil && after.equal(old.tree)
		r.verify(r.unchanged, "baseline mutated")
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return r, e
	}
	r.written = len(entries) > 0
	r.verify(r.written == t.shouldWrite(), "unexpected output state")
	if r.written {
		got, e := readTree(dst)
		r.verify(len(entries) == 1 && e == nil && got.equal(next.tree), "export file set or bytes")
	}
	r.verify(r.code == t.exit(), "exit")
	if code == 1 {
		r.statusGot = "invalid"
		r.verify(out == "" && diag != "" && strings.Contains(diag, t.evidence), "expected rejection")
	} else {
		var p report
		if e := json.Unmarshal([]byte(out), &p); e != nil {
			r.verify(false, "missing JSON")
		} else {
			r.verify(diag == "", "unexpected diagnostic")
			r.audit(p, old, next, x.events)
		}
	}
	r.verify(r.statusGot == r.status, "status")
	return r, nil
}

func (t trial) exit() int {
	if t.status == "invalid" {
		return 1
	}
	if t.status == "review" {
		return 3
	}
	return 0
}
func (t trial) shouldWrite() bool { return t.exit() == 0 && t.mode != "preview" }

func measure(adapter, binary string) ([]row, error) {
	f, e := fixtures(filepath.Join("..", "examples"))
	if e != nil {
		return nil, e
	}
	root, e := os.MkdirTemp("", "ouroboros-renewcheck-*")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(root)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s := suite{root, adapter, binary, samples(f), map[string]batch{}}
	var rows []row
	for _, t := range design() {
		got, err := s.measure(ctx, t)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t.id, err)
		}
		rows = append(rows, got)
	}
	return rows, nil
}
