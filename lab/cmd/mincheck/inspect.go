package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

func marked(b []byte) bool {
	for _, m := range []string{"MX-", "2026-03-31T", "2026-04-01T", "ouroboros-mapping-v1", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"} {
		if bytes.Contains(b, []byte(m)) {
			return true
		}
	}
	return false
}

// Isolate just one top-level field, retaining the original bytes everywhere
// else. Re-encoding the comparison report could hide formatting changes or
// accidental drops of fields the experiment does not otherwise understand.
func splitReport(raw []byte) ([]byte, json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, nil, errors.New("missing report object")
	}
	seen := map[string]bool{}
	pub := raw
	var info json.RawMessage
	for begin := d.InputOffset(); d.More(); begin = d.InputOffset() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return nil, nil, errors.New("invalid or duplicate report key")
		}
		seen[name] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, nil, errors.New("invalid public report")
		}
		if name == "minimization" {
			end := d.InputOffset()
			if len(seen) == 1 && d.More() {
				end += int64(bytes.IndexByte(raw[end:], ',') + 1)
			}
			pub = append(slices.Clone(raw[:begin]), raw[end:]...)
			info = value
		}
	}
	if !json.Valid(raw) || !json.Valid(pub) {
		return nil, nil, errors.New("incomplete report")
	}
	return pub, info, nil
}

func parseInfo(raw json.RawMessage) (marks, error) {
	remaining := map[string]marks{"people": people, "contact": contact, "notes": notes, "local_keys": 0}
	var bits marks
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') || !json.Valid(raw) {
		return 0, errors.New("missing minimization")
	}
	for d.More() {
		key, _ := d.Token()
		name, _ := key.(string)
		bit, found := remaining[name]
		token, err = d.Token()
		b, ok := token.(bool)
		if !found || err != nil || !ok || name == "local_keys" && !b {
			return 0, errors.New("invalid minimization fields")
		}
		delete(remaining, name)
		if b {
			bits |= bit
		}
	}
	if len(remaining) != 0 {
		return 0, errors.New("incomplete minimization")
	}
	return bits, nil
}

type flow struct {
	Index, Variant    int
	Industry          string
	Equipment, Stages []string
	Scene             string `json:"scenario_sha256"`
	Review            string `json:"review_sha256"`
}

type report struct {
	Schema, Status, Source string
	Candidate              string `json:"candidate_sha256"`
	Baseline               string `json:"baseline_sha256"`
	Exportable             *bool
	Before, After          []flow
	Sensitivity            *struct{ State string }
	Quality                *struct {
		Load  bool `json:"missing_load"`
		Shift bool `json:"missing_shift"`
	}
}

type result struct {
	report
	public, zip []byte
	removed     marks
}

func (r result) checkState() string {
	if r.Sensitivity == nil {
		return ""
	}
	return r.Sensitivity.State
}

func digest(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

func (r result) inspectZIP() error {
	z, err := zip.NewReader(bytes.NewReader(r.zip), int64(len(r.zip)))
	n := len(r.After)
	count := n * 2
	if n > 1 {
		count++
	}
	if err != nil || n < 1 || n > 2 || len(z.File) != count || marked(r.zip) {
		return errors.New("unexpected ZIP content")
	}
	members := make(map[string][]byte)
	var names []string
	for _, f := range z.File {
		if !f.Mode().IsRegular() || f.UncompressedSize64 > 32<<10 || members[f.Name] != nil || marked([]byte(f.Name)) {
			return errors.New("unexpected ZIP member")
		}
		body, err := f.Open()
		if err != nil {
			return errors.New("cannot read ZIP member")
		}
		part, err := io.ReadAll(io.LimitReader(body, (32<<10)+1))
		closeErr := body.Close()
		if err != nil || closeErr != nil || len(part) > 32<<10 || !json.Valid(part) || marked(part) {
			return errors.New("invalid or marked member")
		}
		members[f.Name] = part
		names = append(names, f.Name)
	}
	if n > 1 && members["index.json"] == nil {
		return errors.New("missing index")
	}
	slices.Sort(names)
	var batch bytes.Buffer
	batch.WriteString("ouroboros-renew-v1\x00")
	for _, name := range names {
		batch.WriteString(name)
		batch.WriteByte(0)
		_ = binary.Write(&batch, binary.BigEndian, uint64(len(members[name])))
		batch.Write(members[name])
	}
	if digest(batch.Bytes()) != r.Candidate {
		return errors.New("candidate digest disagrees with ZIP")
	}
	for i, f := range r.After {
		path := ""
		if n > 1 {
			path = fmt.Sprintf("flow-%02d/", i+1)
		}
		scene, review := members[path+"scenario.json"], members[path+"review.json"]
		if scene == nil || review == nil || digest(scene) != f.Scene || digest(review) != f.Review {
			return errors.New("scenario or review digest mismatch")
		}
	}
	return nil
}

func (r result) corresponds(s source) bool {
	want := s.routes()
	variant := max(1, s.variant)
	if len(want) != len(r.After) || r.checkState() != s.check {
		return false
	}
	if !s.ordinary && (r.Quality == nil || r.Quality.Load || r.Quality.Shift != s.missingShift) {
		return false
	}
	for i, item := range want {
		got := r.After[i]
		if got.Industry != item.industry || !slices.Equal(got.Equipment, []string{item.asset}) ||
			!slices.Equal(got.Stages, item.stages) || got.Index != i+1 || got.Variant != variant {
			return false
		}
	}
	return true
}
