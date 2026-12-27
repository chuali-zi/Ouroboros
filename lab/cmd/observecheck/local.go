package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

const (
	sourceHash = "e52247a018c3b5f785f986aeb5f29cfb931d1e224566a2c3122725e11b40d542"
	schema     = "ouroboros-trace-v1"
)

var pinned = []header{
	{schema, "6221e3af5d24b9204a4b3c4c374322ff980da77423422d7a1b4ae6a7104a7cdf", "b4735f76236aab267b202fcece02c6c97d7358e7ec7f876636980089d6d690ef", budget},
	{schema, "93cd2da58ece8e41d98c2534e6b2009b3322ce06c408eecf4c69622259b47517", "620f3d5122d902ffd0bfcde17239b10a260dde0b5ace6eea25f7239c36e68450", budget},
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// Six invented orders, two attachment levels and one route. The same
// public scenario/review fingerprints are checked before either is used.
func source() ([]byte, error) {
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	rows := [][]string{{"矿区", "工作面", "工单号", "设备类型", "环节", "序号", "附件数", "备注"}}
	for n := 1; n <= 6; n++ {
		asset, count := "排水泵", "16"
		if n > 3 {
			asset, count = "矿卡", "1"
		}
		for i, step := range []string{"交接班", "巡检", "归档"} {
			rows = append(rows, []string{"OBS_ORIGIN_MAIN", "OBS_ORIGIN_BRANCH", "OBS_ORIGIN_" + strconv.Itoa(n), asset, step, strconv.Itoa(i + 1), count, "OBS_ORIGIN_TEXT"})
		}
	}
	if err := writer.WriteAll(rows); err != nil {
		return nil, err
	}
	if digest(buf.Bytes()) != sourceHash {
		return nil, errors.New("synthetic source changed")
	}
	return buf.Bytes(), nil
}

type capped struct{ buf bytes.Buffer }

func (c *capped) Write(data []byte) (int, error) {
	if c.buf.Len()+len(data) > 2<<20 {
		return 0, errors.New("excess output")
	}
	return c.buf.Write(data)
}

func invoke(ctx context.Context, path string, input []byte, args ...string) ([]byte, error) {
	child, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(child, path, args...)
	cmd.Stdin = bytes.NewReader(input)
	var out capped
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w", filepath.Base(path), args[0], err)
	}
	return out.buf.Bytes(), nil
}

type fixture struct {
	header
	scenario, review string
}

func (f fixture) args() []string {
	return []string{"-mcp", "-scenario", f.scenario, "-review", f.review, "-limit", strconv.Itoa(f.Limit)}
}

func prepare(ctx context.Context, adapter, dir string) ([]fixture, error) {
	raw, e := source()
	if e != nil {
		return nil, e
	}
	var out []fixture
	for i, h := range pinned {
		prefix := filepath.Join(dir, fmt.Sprintf("OBS_INPUT_%d", i))
		x := fixture{h, prefix + "-scenario.json", prefix + "-review.json"}
		for _, spec := range []struct {
			file, sum string
			opts      []string
		}{
			{x.scenario, h.Scenario, []string{"-out", "-"}},
			{x.review, h.Review, []string{"-preview"}},
		} {
			args := append([]string{"-input", "-", "-scope", strconv.Itoa(i + 1)}, spec.opts...)
			b, e := invoke(ctx, adapter, raw, args...)
			if e != nil {
				return nil, e
			}
			if digest(b) != spec.sum {
				return nil, errors.New("synthetic adapter output changed")
			}
			if e = os.WriteFile(spec.file, b, 0600); e != nil {
				return nil, e
			}
		}
		out = append(out, x)
	}
	return out, nil
}
