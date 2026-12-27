package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"unicode/utf8"
)

type evidence struct {
	events, html, replay string // byte digests only
}

func checkPrivacy(body []byte) error {
	if !utf8.Valid(body) {
		return errors.New("invalid UTF-8")
	}
	for _, mark := range []string{"OBS_", "clientInfo", "protocolVersion", "_meta", "矿区设备巡检台", "排水泵组 · ", "矿用运输车 · "} {
		if bytes.Contains(body, []byte(mark)) {
			return errors.New("unexpected source marker or metadata in observer output")
		}
	}
	return nil
}

func outputPair(parent string) (string, []byte, []byte, error) {
	all, e := os.ReadDir(parent)
	if e != nil || len(all) != 1 || !all[0].IsDir() || !strings.HasPrefix(all[0].Name(), "session-") || all[0].Name() == "session-" {
		return "", nil, nil, errors.New("expected one private session directory")
	}
	folder := filepath.Join(parent, all[0].Name())
	items, e := os.ReadDir(folder)
	if e != nil || len(items) != 2 || items[0].Name() != "events.jsonl" || items[1].Name() != "report.html" {
		return "", nil, nil, errors.New("expected events.jsonl and report.html only")
	}
	var pair [2][]byte
	for i, item := range items {
		info, e := item.Info()
		if e != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 1<<20 {
			return "", nil, nil, errors.New("unexpected evidence file")
		}
		pair[i], e = os.ReadFile(filepath.Join(folder, item.Name()))
		if e != nil {
			return "", nil, nil, e
		}
		if e = checkPrivacy(pair[i]); e != nil {
			return "", nil, nil, e
		}
	}
	if len(pair[0]) > 32<<10 || !bytes.Contains(bytes.ToLower(pair[1]), []byte("<html")) {
		return "", nil, nil, errors.New("oversized trace or missing HTML report")
	}
	return filepath.Join(folder, items[0].Name()), pair[0], pair[1], nil
}

func compareTrace(got, want []byte) error {
	if bytes.Equal(got, want) {
		return nil
	}
	a, b := bytes.Split(got, []byte{'\n'}), bytes.Split(want, []byte{'\n'})
	for i, x := range a {
		if i >= len(b) || !bytes.Equal(x, b[i]) {
			return fmt.Errorf("event projection mismatch at file line %d", i+1)
		}
	}
	return errors.New("truncated projection")
}

func compareReport(data []byte, want report) error {
	if bytes.Count(data, []byte{'\n'}) != 1 || data[len(data)-1] != '\n' {
		return errors.New("expected one replay JSON line")
	}
	if err := checkPrivacy(data); err != nil {
		return err
	}
	var observed, expected map[string]any
	if json.Unmarshal(data, &observed) != nil || len(observed) != 5 {
		return errors.New("unexpected replay shape")
	}
	// Both null and [] mean no complete chains. The field must exist.
	if len(want.Chains) == 0 && observed["chains"] == nil {
		want.Chains = nil
	}
	raw, e := json.Marshal(want)
	if e != nil {
		return e
	}
	if e = json.Unmarshal(raw, &expected); e != nil {
		return e
	}
	for _, k := range []string{"header", "footer", "summary", "chains", "rows"} {
		a, present := observed[k]
		if !present || !reflect.DeepEqual(a, expected[k]) {
			if items, ok := a.([]any); ok {
				correct, _ := expected[k].([]any)
				for i, v := range items {
					if i >= len(correct) || !reflect.DeepEqual(v, correct[i]) {
						return fmt.Errorf("replay differs in %s entry %d", k, i+1)
					}
				}
			}
			return fmt.Errorf("replay differs in %s", k)
		}
	}
	return nil
}

type suite struct {
	dir, binary, observer string
	seen                  map[string]bool
}

func (q suite) verify(ctx context.Context, s *script, f fixture, version, marker string) (reference, evidence, error) {
	var ref reference
	var proof evidence
	input, e := s.input(version, marker)
	if e != nil {
		return ref, proof, e
	}
	baseline, e := invoke(ctx, q.binary, input, f.args()...)
	if e != nil {
		return ref, proof, e
	}
	ref, e = derive(s, f.header, baseline, version, marker)
	if e != nil {
		return ref, proof, e
	}

	dir, e := os.MkdirTemp(q.dir, "OBS_DIR_")
	if e != nil {
		return ref, proof, e
	}
	actual, e := invoke(ctx, q.observer, input, append(f.args(), "-dir", dir)...)
	if e != nil {
		return ref, proof, e
	}
	if !bytes.Equal(actual, baseline) {
		return ref, proof, errors.New("observer altered stdio replies")
	}
	file, events, html, e := outputPair(dir)
	if e != nil {
		return ref, proof, e
	}
	session := filepath.Base(filepath.Dir(file))
	if q.seen[session] {
		return ref, proof, errors.New("repeated session name")
	}
	q.seen[session] = true
	if e = compareTrace(events, ref.events); e != nil {
		return ref, proof, e
	}
	replay, e := invoke(ctx, q.observer, nil, "-replay", file, "-scenario", f.scenario, "-review", f.review)
	if e != nil {
		return ref, proof, e
	}
	if e = compareReport(replay, ref.report); e != nil {
		return ref, proof, e
	}
	after, tr, page, e := outputPair(dir)
	if e != nil || file != after || !bytes.Equal(tr, events) || !bytes.Equal(page, html) {
		return ref, proof, errors.New("replay changed saved evidence")
	}
	proof = evidence{digest(events), digest(html), digest(replay)}
	return ref, proof, nil
}

func (q suite) measure(ctx context.Context, fixtures []fixture) ([]reference, error) {
	var measured []reference
	q.seen = map[string]bool{}
	for _, s := range cases() {
		var first evidence
		for i, version := range versions {
			ref, proof, e := q.verify(ctx, s, fixtures[s.flow], version, "PRIMARY")
			if e != nil {
				return nil, fmt.Errorf("%s %s: %w", s.name, version, e)
			}
			if i == 0 {
				measured = append(measured, ref)
				first = proof
			} else if proof != first {
				return nil, fmt.Errorf("%s: evidence differs between protocols", s.name)
			}
		}
		// Vary IDs, metadata and client name at a fixed protocol. The two
		// stdout streams now have different IDs but each must match its
		// own control and all three evidence digests must stay identical.
		if s.varyClient {
			_, alternate, e := q.verify(ctx, s, fixtures[s.flow], versions[0], "SECONDARY")
			if e != nil {
				return nil, e
			}
			if alternate != first {
				return nil, errors.New("client metadata changed observer output")
			}
		}
	}
	if len(q.seen) != len(measured)*len(versions)+1 {
		return nil, errors.New("missing client variation")
	}
	return measured, nil
}
