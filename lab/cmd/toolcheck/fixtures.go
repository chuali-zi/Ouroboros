package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
)

// Only pinned public examples reach adapt. A second digest binds the exact
// scenario.json and review.json bytes, in that order, before either is used.
var examples = map[string]string{
	"mine-branches.csv": "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29",
	"mine-loads.csv":    "737e3ce140ed8bee001907b4de93f4f4725b666d9cad449bbe5c97eae67685a0",
	"warehouse.csv":     "b40126c4e8d19b15dd7186738f0ba88a718a53961e2991fc3b469ca25e6b06da",
	"factory.csv":       "9d25e9ff6357b7aaedc5a44fbf7630d0abf084c1b5e37a2756dffa33c62a9453",
	"equipment.json":    "99fb756bbbea886007f87b72d9de1f1a577d75e83c2a17cd2dd38b85ec7197c8",
	"mine-fields.json":  "5854b47dfa2832b4d1cfee968b915e81ac5a02440736923daa0f2b209643dcac",
}

type sample struct {
	name, file     string
	scope, variant int
	pair           string
}

var workflows = []sample{
	{"同矿排水", "mine-branches.csv", 1, 1, "bc77afba43afcd4422a77c6558d29e39798b97ecb2a05923945558f610c43fdc"},
	{"同矿运输", "mine-branches.csv", 2, 1, "687c6a4192adf8c859e4fc84c2920f1f644f8ce8fbcfbc70f9358bb39014609d"},
	{"同序泵组", "mine-loads.csv", 1, 2, "97c1c1e0f451df869d9ca81d7133bb528951915bc3efe4e1ff1cd6903bc7f91f"},
	{"同序矿卡", "mine-loads.csv", 2, 2, "8e8d6ab4b0ccbc53833234b726745911d52a3e65ec9b0eb7d2954c20442cdf95"},
	{"仓储拣配", "warehouse.csv", 1, 1, "5b52d38ea86e40246fa4ca9db57fa9163a22a017872fbf8abe5da01b3d8cbe97"},
	{"制造工序", "factory.csv", 1, 2, "0e3feeba32eda60ab5e92ca703eee3b06df717a798e6b6ee79c58c401959bafe"},
	{"设备后勤", "equipment.json", 1, 9999, "a14445d1a62663e9bbade3787463150c03d4613b5754ec7ec05f35acded9dfb8"},
}
var reduced = sample{"少一张运输单", "mine-branches.csv", 1, 1, "343b5b487d86e68092bf3335e9191f695ecbacb64ff003a731b90487ca85a005"}
var alternate = sample{"另一变体", "mine-branches.csv", 1, 2, "17e36c2c2c3993db83111d27f8ec9f9489b2db9c807649a40ad40fd64b4904bf"}
var preview = sample{"只有表头", "mine-fields.json", 1, 1, "6db23612e75c8029b09f53f816147688551763f99313a019c7f58a43eda61ce2"}

type scenario struct {
	sample
	profile, review string
	plan            localmcp.Plan
	reportID        string
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func generate(ctx context.Context, adapter, root string, f sample) (scenario, error) {
	var out scenario
	data, err := os.ReadFile(filepath.Join("..", "examples", "adapt", f.file))
	if err != nil || digest(data) != examples[f.file] {
		return out, errors.New("run from lab with the original synthetic inputs")
	}
	if f == reduced {
		// Only this fixed CSV is transformed. Remove the entire ninth order.
		rows := bytes.SplitAfter(data, []byte("\n"))
		data = nil
		for _, row := range rows {
			if !bytes.Contains(row, []byte(",SYNTHETIC-8,")) {
				data = append(data, row...)
			}
		}
	}
	dir := filepath.Join(root, f.pair[:16])
	cmd := exec.CommandContext(ctx, adapter, "-input", "-", "-scope", strconv.Itoa(f.scope), "-variant", strconv.Itoa(f.variant), "-out", dir)
	cmd.Stdin = bytes.NewReader(data)
	if err := cmd.Run(); err != nil {
		return out, fmt.Errorf("%s: adapter: %w", f.name, err)
	}
	out.sample = f
	out.profile = filepath.Join(dir, "scenario.json")
	out.review = filepath.Join(dir, "review.json")
	raw, e1 := os.ReadFile(out.profile)
	report, e2 := os.ReadFile(out.review)
	if e1 != nil || e2 != nil || digest(append(raw, report...)) != f.pair {
		return out, fmt.Errorf("%s: unexpected scene or report", f.name)
	}
	var p struct {
		Title  string
		Lines  []string
		Trail  struct{ Stations []string }
		Stages []struct {
			Title  string
			Checks []string
		}
		Inventory struct {
			Max int `json:"max_pending"`
			Per int `json:"per_check"`
		}
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return out, err
	}
	if len(p.Stages) < 3 || len(p.Stages) > 5 || len(p.Trail.Stations) != len(p.Stages) || len(p.Lines) < 2 {
		return out, errors.New("unexpected synthetic fixture dimensions")
	}
	out.plan = localmcp.Plan{Profile: digest(raw)[:16], Title: p.Title, Lines: p.Lines, MaxPending: p.Inventory.Max, PerCheck: p.Inventory.Per}
	for i, v := range p.Stages {
		if len(v.Checks) != 2 {
			return out, errors.New("missing check or evidence")
		}
		out.plan.Stages = append(out.plan.Stages, localmcp.Stage{Title: v.Title, Station: p.Trail.Stations[i], Check: v.Checks[0], Evidence: v.Checks[1]})
	}
	out.reportID = digest(report)[:16]
	return out, nil
}

// Rejection must precede the first protocol message. Missing executables,
// deadlines, a successful EOF and unrelated process errors are all failures.
func checkGates(ctx context.Context, adapter, binary, root string, pump, truck scenario) (int, error) {
	header, err := generate(ctx, adapter, root, preview)
	if err != nil {
		return 0, err
	}
	other, err := generate(ctx, adapter, root, alternate)
	if err != nil {
		return 0, err
	}
	original, err := os.ReadFile(pump.review)
	if err != nil {
		return 0, err
	}
	compact := filepath.Join(root, "compact.json")
	extra := filepath.Join(root, "extra.json")
	var buf bytes.Buffer
	if err = json.Compact(&buf, original); err != nil {
		return 0, err
	}
	if err = os.WriteFile(compact, buf.Bytes(), 0600); err != nil {
		return 0, err
	}
	modified := bytes.Replace(original, []byte("{\n"), []byte("{\n  \"extra\": \"SYNTHETIC-MARKER\",\n"), 1)
	if err = os.WriteFile(extra, modified, 0600); err != nil {
		return 0, err
	}
	const badPair = "请提供匹配的完整合成流程与复核报告"
	cases := []struct{ name, scene, report, diagnostic string }{
		{"缺少报告", pump.profile, "", "参数无效，请使用 rotation -h 查看说明"},
		{"仅表头", header.profile, header.review, badPair},
		{"另一流程", pump.profile, truck.review, badPair},
		{"另一变体", pump.profile, other.review, badPair},
		{"重排报告", pump.profile, compact, badPair},
		{"多余字段", pump.profile, extra, badPair},
	}
	for _, c := range cases {
		args := []string{"-mcp", "-scenario", c.scene}
		if c.report != "" {
			args = append(args, "-review", c.report)
		}
		stdout, err := exec.CommandContext(ctx, binary, args...).Output()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(stdout) != 0 || strings.TrimSpace(string(exit.Stderr)) != c.diagnostic {
			return 0, fmt.Errorf("%s: expected a clean startup refusal", c.name)
		}
	}
	return len(cases), nil
}
