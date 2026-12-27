package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Pinned, deliberately synthetic inputs only. In particular this runner must
// not turn an operator's local business sample into a distributable report.
type specimen struct {
	file, hash, label, code, order string
	count, per, scope              int
}

var approved = []specimen{
	{"mine-drainage.csv", "daa00d6f27f44a0d904a092e45027824a970bbd84a269f7860faf3a8ae39cb23", "井下排水", "mining", "班次交接 设备巡检 排水复核 检修复查 交接归档", 240, 2, 0},
	{"mine-haulage.csv", "66d8da985d30739882588803f5cae9d554753d2cd418ba06c832437776510efc", "露天运输", "mining", "班次交接 运输交接 设备巡检 交接归档", 192, 1, 0},
	{"warehouse.csv", "b40126c4e8d19b15dd7186738f0ba88a718a53961e2991fc3b469ca25e6b06da", "仓储拣配", "logistics", "收货登记 上架核对 拣配复核 装箱复核 发运交接", 240, 2, 0},
	{"factory.csv", "9d25e9ff6357b7aaedc5a44fbf7630d0abf084c1b5e37a2756dffa33c62a9453", "制造工序", "manufacturing", "生产领料 首件确认 工序巡检 成品复核 完工交接", 240, 2, 0},
	{"equipment.json", "99fb756bbbea886007f87b72d9de1f1a577d75e83c2a17cd2dd38b85ec7197c8", "设备后勤", "medical", "到库登记 科室领用 保养核对 归还复查 资产归档", 240, 1, 0},
	{"mine-fields.json", "5854b47dfa2832b4d1cfee968b915e81ac5a02440736923daa0f2b209643dcac", "只给矿区表头", "mining", "班次交接 设备巡检 检修复查 交接归档", 192, 2, 0},
	{"mine-branches.csv", "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29", "同矿 · 排水", "mining", "班次交接 设备巡检 排水复核 交接归档", 192, 2, 1},
	{"mine-branches.csv", "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29", "同矿 · 运输", "mining", "班次交接 运输交接 交接归档", 144, 1, 2},
	{"mine-loads.csv", "737e3ce140ed8bee001907b4de93f4f4725b666d9cad449bbe5c97eae67685a0", "同序 · 泵组", "mining", "班次交接 设备巡检 交接归档", 144, 2, 1},
	{"mine-loads.csv", "737e3ce140ed8bee001907b4de93f4f4725b666d9cad449bbe5c97eae67685a0", "同序 · 矿卡", "mining", "班次交接 设备巡检 交接归档", 144, 1, 2},
}

type profile struct {
	Version string
	Stages  []struct {
		Title, Note string
		Checks      []string
	}
	Trail struct {
		Depth    int
		Stations []string
	}
	Followup struct {
		Rounds int
		Checks []struct{ Label, Note string }
	}
	Inventory struct {
		Max int `json:"max_pending"`
		Per int `json:"per_check"`
	}
}
type preview struct {
	Code      string
	Scenario  string `json:"scenario_id"`
	Roots     int    `json:"synthetic_tickets"`
	Documents int    `json:"initial_documents"`
	Example   struct {
		Ticket, Asset string
		Counts        []int
		Listed        int
		Children      []string
	}
}

func inspectProfile(x specimen, body, audit []byte) (preview, error) {
	var p profile
	var v preview
	bad := errors.New("unexpected adapted workflow")
	if json.Unmarshal(body, &p) != nil || json.Unmarshal(audit, &v) != nil || v.Code != x.code || p.Version != "fit-"+x.code+"-v1" || v.Roots != x.count || v.Documents != 2*x.count*p.Trail.Depth || v.Scenario != fmt.Sprintf("%x", sha256.Sum256(body))[:16] {
		return v, bad
	}
	for _, s := range []string{"CASE-DEMO-", "SYNTHETIC-", "演练员工", "演练站点", "DEMO-SITE", "TRAINING-", "example.invalid", "KIT-DEMO", "演练后勤区", "EXAMPLE-"} {
		if bytes.Contains(body, []byte(s)) || bytes.Contains(audit, []byte(s)) {
			return v, errors.New("synthetic source marker appeared in output")
		}
	}
	if x.scope == 1 && (!bytes.Contains(body, []byte("排水泵组")) || bytes.Contains(body, []byte("矿用运输车"))) {
		return v, bad
	}
	if x.scope == 2 && (!bytes.Contains(body, []byte("矿用运输车")) || bytes.Contains(body, []byte("排水泵组"))) {
		return v, bad
	}
	want := strings.Fields(x.order)
	if len(want) != len(p.Stages) || len(want) != len(p.Trail.Stations) || len(want) != len(p.Followup.Checks) || p.Trail.Depth != len(want)*3 || p.Inventory.Per != x.per || p.Followup.Rounds*x.per < p.Inventory.Max {
		return v, bad
	}
	for i, stage := range p.Stages {
		if want[i] != stage.Title || len(stage.Checks) != 2 || p.Trail.Stations[i] == "" {
			return v, bad
		}
		doc := strings.TrimPrefix(stage.Checks[0], "核对")
		if doc == "" || !strings.Contains(p.Followup.Checks[i].Label, doc) || !strings.Contains(stage.Note, doc) || (i+1 < len(want) && !strings.Contains(p.Stages[i+1].Note, doc)) {
			return v, bad
		}
	}
	return v, nil
}

func prepareAdapted(ctx context.Context, adapter, dir string, x specimen) (spec, preview, error) {
	var zero spec
	var empty preview
	raw, e := os.ReadFile(filepath.Join("..", "examples", "adapt", x.file))
	if e != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != x.hash {
		return zero, empty, errors.New("sample does not match synthetic fixture")
	}
	dest := filepath.Join(dir, fmt.Sprintf("%s.%d.output", x.file, x.scope))
	cmd := exec.CommandContext(ctx, adapter, "-out", dest, "-scope", fmt.Sprint(x.scope))
	cmd.Stdin = bytes.NewReader(raw)
	if e = cmd.Run(); e != nil {
		return zero, empty, e
	}
	path := filepath.Join(dest, "scenario.json")
	b, e := os.ReadFile(path)
	if e != nil {
		return zero, empty, e
	}
	r, e := os.ReadFile(filepath.Join(dest, "review.json"))
	if e != nil {
		return zero, empty, e
	}
	v, e := inspectProfile(x, b, r)
	if e != nil {
		return zero, empty, e
	}
	s, e := read(path, x.label, false)
	if e != nil || s.digest != v.Scenario || s.count() != x.count {
		return zero, empty, errors.New("service input mismatch")
	}
	return s, v, nil
}

func checkExample(v preview, dp depthProfile) error {
	ex := v.Example
	if len(dp.roots) == 0 || dp.roots[0].Ticket != ex.Ticket || dp.roots[0].Issued < 2 || dp.roots[0].Issued != len(ex.Children) || len(ex.Counts) != len(ex.Children)+1 || ex.Counts[0] != ex.Listed-dp.roots[0].Initial {
		return errors.New("first ticket mismatch")
	}
	for i, n := range ex.Counts {
		if n != min(ex.Listed, ex.Counts[0]+i*dp.per) {
			return errors.New("first ticket arithmetic")
		}
	}
	return nil
}

func adapted(ctx context.Context, adapter, binary, csvPath string, out io.Writer) error {
	exe, e := filepath.Abs(adapter)
	if e != nil {
		return e
	}
	dir, e := os.MkdirTemp("", "adapt-replay-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	var rows []run
	var result bytes.Buffer
	fmt.Fprint(&result, "# 从本地适配到独立会话\n\n[八个输入与冲突样例](../../examples/adapt) · [复算方法](../../docs/adapt.md) · [逐会话记录](adapted.csv)\n\n")
	fmt.Fprint(&result, "先运行独立的适配器，核对生成的行业、岗位、环节、单据关联和配置指纹。把生成的 scenario.json 交给本机服务，逐张原单从公开清单进入，再检查首单预览与实际结果。只统计受控的合成样本。“同矿”两项由同一张合成表自动拆分，分别核对各自设备和流程。“同序”两项来自另一张表，环节相同，按对象对应的不同附件档分组。\n\n")
	fmt.Fprintln(&result, "| 输入 | 场景指纹 | 原单 | 起初待核 | 有增量的派单 | 首次已齐 | 核齐后通过 | 最深增量轮数 | 按数办理请求 | 成功正文字节 |")
	fmt.Fprintln(&result, "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
	all, changed, initial, requests, matches := 0, 0, 0, 0, 0
	var volume uint64
	for _, x := range approved {
		s, v, e := prepareAdapted(ctx, exe, dir, x)
		if e != nil {
			return fmt.Errorf("%s: %w", x.label, e)
		}
		r, e := collect(ctx, s, binary)
		if e != nil {
			return fmt.Errorf("%s: %w", x.label, e)
		}
		dp, e := measureDepth(r)
		if e != nil || dp.accepted != x.count || dp.left != 0 || dp.actual != dp.needed {
			return fmt.Errorf("completion: %s", x.label)
		}
		if e = checkExample(v, dp); e != nil {
			return e
		}
		rows = append(rows, r)
		all += x.count
		changed += dp.orders
		initial += dp.initial
		volume += dp.body
		requests += dp.requests
		matches += r.summarize(both).All
		fmt.Fprintf(&result, "| %s | %s | %d | %d | %d | %d | %d | %d | %d | %d |\n", x.label, s.digest, x.count, dp.initial, dp.orders, dp.byDepth[0], dp.accepted, dp.actual, dp.requests, dp.body)
	}
	var b bytes.Buffer
	if e = table(&b, rows); e != nil {
		return e
	}
	fmt.Fprintf(&result, "\n按数办理共 %d 张原单，起初合计待核 %d 份，全部补齐。%d 次派单都减少了缺口。共 %d 次本机访客请求，成功 JSON 正文 %d 字节。表中计数只取这一种任务。\n", all, initial, changed, requests, volume)
	fmt.Fprintf(&result, "\n每张原单另用独立工作区执行只看原单、核对两联、核对后办理三种任务。四种共 %d 个会话。在 %d 次核对后办理中有 %d 次同时形成四类行为信号。固定的正常任务也可以产生这些信号，不以此推断访问者身份、意图或防御成功。\n", 4*all, all, matches)
	fmt.Fprintf(&result, "\n逐会话 CSV 的 SHA-256 为 %x。\n", sha256.Sum256(b.Bytes()))
	if csvPath != "" {
		f, e := os.OpenFile(csvPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(b.Bytes())
		if e = errors.Join(e, f.Close()); e != nil {
			return e
		}
	}
	_, e = out.Write(result.Bytes())
	return e
}
