package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// A nonzero exit alone cannot pass a rejection test. Require the correct
// public diagnostic, empty stdout and no generated directory.
func refusal(stderr []byte) string {
	for _, x := range [][2]string{
		{"出现多个行业的证据", mixed}, {"行业证据不足", weak}, {"行业列里有未支持的类别", foreign},
		{"同一条流程内的设备与专用环节不相符", clash}, {"完整流程的支持不足或分支过多", fragmented},
		{"无法读取样本", malformed},
		{"同一工单编号下的站点信息不一致", stationConflict}, {"工单分区不完整", missingPartition},
	} {
		if bytes.HasPrefix(stderr, []byte(x[0])) {
			return x[1]
		}
	}
	return "未知错误"
}

// Include the return status, both output streams, every relative path
// and every file digest. Ignore only OS-specific path separators and
// file metadata. No path is taken from the product's JSON.
func seal(accepted bool, stdout, stderr []byte, files map[string][]byte) (string, bool) {
	parts := []string{fmt.Sprintf("%t %s %s", accepted, digest(stdout), digest(stderr))}
	seen := bytes.Contains(stdout, []byte(marker)) || bytes.Contains(stderr, []byte(marker))
	for name, body := range files {
		seen = seen || strings.Contains(name, marker) || bytes.Contains(body, []byte(marker))
		parts = append(parts, fmt.Sprintf("%q %s", name, digest(body)))
	}
	slices.Sort(parts)
	return digest([]byte(strings.Join(parts, "\n"))), seen
}

func attempt(ctx context.Context, adapter, dir string, tc *trial, input []byte) (observed, error) {
	var o observed
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, adapter, "-input", "-", "-sector", tc.option, "-out", dir)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if c.Err() != nil {
		return o, c.Err()
	}
	files := map[string][]byte{}
	if err != nil {
		var status *exec.ExitError
		if !errors.As(err, &status) || status.ExitCode() != 1 {
			return o, err
		}
		o.refusal = refusal(stderr.Bytes())
		if o.refusal != tc.refusal {
			if tc.refusal == "" {
				o.issue("错误拒绝")
			} else {
				o.issue("拒绝原因不符")
			}
		}
		if _, e := os.Stat(dir); !os.IsNotExist(e) || stdout.Len() != 0 {
			o.issue("拒绝后遗留产物")
		}
	} else {
		if stderr.Len() != 0 || stdout.Len() == 0 {
			o.issue("命令输出异常")
		}
		e := filepath.WalkDir(dir, func(path string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				return errors.New("unexpected output type")
			}
			rel, e := filepath.Rel(dir, path)
			if e != nil {
				return e
			}
			b, e := os.ReadFile(path)
			if e == nil {
				files[filepath.ToSlash(rel)] = b
			}
			return e
		})
		if e != nil {
			return o, e
		}
		o.inspect(tc, files)
	}
	code, leak := seal(err == nil, stdout.Bytes(), stderr.Bytes(), files)
	o.digest = code
	if leak {
		o.issue("来源标记进入输出")
	}
	return o, nil
}

type measurement struct {
	test              *trial
	mode, source      string
	rows              int
	sameInput, stable bool
	observed
}

func evaluate(ctx context.Context, adapter string) ([]measurement, error) {
	tmp, e := os.MkdirTemp("", "fitmatrix-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(tmp)
	standalone := map[string]string{}
	controls := map[string]string{}
	var rows []measurement
	for _, tc := range cases() {
		var base observed
		var first string
		for i, mode := range modes {
			data, n, e := tc.source.encode(mode)
			if e != nil {
				return nil, e
			}
			result, e := attempt(ctx, adapter, filepath.Join(tmp, fmt.Sprint(len(rows))), tc, data)
			if e != nil {
				return nil, fmt.Errorf("%s %s: %w", tc.id, mode, e)
			}
			hash := digest(data)
			if i == 0 {
				base, first = result, hash
				controls[tc.id] = result.digest
			}
			if tc.equivalent != "" && controls[tc.equivalent] != result.digest {
				result.issue("分区与全局唯一编号的输出不同")
			}
			stable := base.digest == result.digest
			if !stable {
				result.issue("等价变换改变命令输出")
			}
			// Check actual bytes, not just the two printed identifiers. The
			// report and index legitimately differ between joint and single.
			for k, id := range tc.references {
				if k >= len(result.profiles) || result.profiles[k] != standalone[id] {
					result.issue("同表混排改变独立场景")
				}
			}
			if i == 0 && len(result.profiles) == 1 {
				standalone[tc.id] = result.profiles[0]
			}
			rows = append(rows, measurement{tc, mode, hash, n, first == hash, stable, result})
		}
	}
	return rows, nil
}
