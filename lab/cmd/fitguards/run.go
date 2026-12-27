package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type answer struct {
	body    []byte
	refusal string
}

const choose = "选择流程"

func classify(text string) string {
	for _, p := range []struct{ prefix, label string }{
		{"同一编号对应不同种类的单据", wrongID},
		{"行业证据不足", weak},
		{"出现多个行业的证据", cross},
		{"同一条流程内的设备与专用环节不相符", mismatch},
		{"完整流程的支持不足或分支过多", unclear},
		{"识别到多条独立流程", choose},
	} {
		if strings.HasPrefix(text, p.prefix) {
			return p.label
		}
	}
	return ""
}

func invoke(ctx context.Context, adapter string, source []byte, args ...string) (answer, error) {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, adapter, append([]string{"-input", "-"}, args...)...)
	cmd.Stdin = bytes.NewReader(source)
	var log bytes.Buffer
	cmd.Stderr = &log
	data, err := cmd.Output()
	if bytes.Contains(data, []byte(sentinel)) || bytes.Contains(log.Bytes(), []byte(sentinel)) {
		return answer{}, errors.New("synthetic marker exposed in output")
	}
	if err == nil {
		if log.Len() != 0 || !json.Valid(data) {
			return answer{}, errors.New("unexpected output on success")
		}
		return answer{body: data}, nil
	}
	var exit *exec.ExitError
	reason := classify(log.String())
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || len(data) > 0 || reason == "" {
		return answer{}, fmt.Errorf("unexpected CLI failure: %w", err)
	}
	return answer{refusal: reason}, nil
}

func observe(ctx context.Context, adapter string, t trial) (result, error) {
	call := func(args ...string) (answer, error) { return invoke(ctx, adapter, t.input, args...) }
	pre, e := call("-preview")
	if e != nil {
		return result{}, e
	}
	out, e := call("-out", "-")
	if e != nil {
		return result{}, e
	}
	if pre.refusal != "" {
		scoped, e := call("-scope", "1", "-out", "-")
		if e != nil {
			return result{}, e
		}
		if pre.refusal == choose || pre.refusal != out.refusal || pre.refusal != scoped.refusal {
			return result{}, errors.New("inconsistent rejection in preview, direct and scoped output")
		}
		return result{kind: pre.refusal}, nil
	}
	if out.refusal == "" {
		return inspectResult(pre.body, out.body, nil)
	}
	var m manifest
	if out.refusal != choose || json.Unmarshal(pre.body, &m) != nil || m.Schema != "ouroboros-flows-v1" || m.Variant != 1 || len(m.Flows) != 2 {
		return result{}, errors.New("expected consistent single result or two scoped results")
	}
	var kinds, hashes, notes []string
	for i, f := range m.Flows {
		if f.Index != i+1 {
			return result{}, errors.New("wrong manifest sequence")
		}
		scope := strconv.Itoa(i + 1)
		review, e := call("-scope", scope, "-preview")
		if e != nil {
			return result{}, e
		}
		raw, e := call("-scope", scope, "-out", "-")
		if e != nil {
			return result{}, e
		}
		got, e := inspectResult(review.body, raw.body, &f)
		if e != nil {
			return result{}, e
		}
		kinds = append(kinds, got.kind)
		hashes = append(hashes, got.hash)
		if got.notice != "" {
			notes = append(notes, got.notice)
		}
	}
	return result{strings.Join(kinds, "+"), strings.Join(notes, "+"), strings.Join(hashes, "+")}, nil
}

type measured struct {
	trial
	result
}

func (m measured) ok() bool { return m.want == m.kind && m.trial.notice == m.result.notice }

func collect(ctx context.Context, adapter string) ([]measured, error) {
	var all []measured
	for _, t := range design() {
		got, e := observe(ctx, adapter, t)
		if e != nil {
			return nil, fmt.Errorf("%s: %w", t.id, e)
		}
		all = append(all, measured{t, got})
	}
	return all, nil
}
