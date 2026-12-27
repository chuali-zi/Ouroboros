// Command paircheck exhausts all single and unordered double omissions
// from two fixed, synthetic representations of the same twelve orders.
package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
)

func outcome(k impact) string { return [...]string{"same", "drainage_shift", "transport_missing"}[k] }
func (r row) reason() string {
	if r.state == "changed" {
		return r.risk.String()
	}
	if r.state == "deferred" {
		return outcome(r.now)
	}
	return "none"
}

func csvRows(s study) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"omitted", "drop_count", "remaining", "candidate_effect", "normal_status", "normal_zip", "sensitivity", "checked_reason", "checked_status", "checked_zip", "public_equal_both_modes", "next_changed", "next_tested"})
	for _, r := range s.rows {
		diff, n := "", ""
		if r.tried > 0 {
			diff, n = strconv.Itoa(r.different), strconv.Itoa(r.tried)
		}
		_ = w.Write([]string{r.drop.labels(), strconv.Itoa(r.drop.size()), strconv.Itoa(orders - r.drop.size()), outcome(r.now), r.status, strconv.FormatBool(r.status == "same"), r.state, r.reason(), r.checked, strconv.FormatBool(r.checked == "same"), "true", diff, n})
	}
	w.Flush()
	return b.Bytes()
}

type tally struct {
	n, same, shifts, lost, written, checked int
	states                                  map[string]int
}

func count(rows []row) tally {
	t := tally{states: map[string]int{}}
	for _, r := range rows {
		t.n++
		switch r.now {
		case intact:
			t.same++
		case shift:
			t.shifts++
		case route:
			t.lost++
		}
		if r.status == "same" {
			t.written++
		}
		if r.checked == "same" {
			t.checked++
		}
		t.states[r.state]++
	}
	return t
}

func markdown(s study) []byte {
	var b bytes.Buffer
	var groups [3][]row
	var details [3][3][]row
	for _, r := range s.rows {
		k := r.drop.size()
		groups[k] = append(groups[k], r)
		if k == 2 {
			a, c := -1, 0
			for i := 0; i < 3; i++ {
				if r.drop.losses(i) > 0 {
					if a < 0 {
						a = i
					}
					c = i
				}
			}
			details[a][c] = append(details[a][c], r)
		}
	}
	d := count(groups[2])
	b.WriteString("# 十二张工单，少两张会怎样\n\n")
	fmt.Fprintf(&b, "完整样本通过逐单检查。少任意一张，普通比较仍能导出与基准逐字节相同的 ZIP。两张一起缺失时，%d 种组合中有 **%d 种改变当前候选**，其余 %d 种保留原批。\n\n", d.n, d.shifts+d.lost, d.same)
	b.WriteString("A 表示早班排水，B 表示夜班排水，C 表示早班运输。每组四张。A 和 B 属于同一条排水流程。每个组合都用两份合成表分别做普通比较和逐单检查。两表结果相同，下表每种组合只计一次。\n\n")
	b.WriteString("| 已少工单 | 组合 | 当前候选相同 | 排水班次改变 | 运输线缺失 | 普通导出 | 普通暂停 | 开启检查导出 | 开启检查暂停 |\n| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for k, x := range groups {
		t := count(x)
		fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d | %d | %d | %d |\n", k, t.n, t.same, t.shifts, t.lost, t.written, t.n-t.written, t.checked, t.n-t.checked)
	}
	b.WriteString("\n两种模式均无输入拒绝。暂停时保留对比报告，没有写出 ZIP。\n\n")
	b.WriteString("## 哪两张一起缺失\n\n| 缺失组别 | 组合 | 当前影响 | 逐单检查 | 复核原因 |\n| --- | ---: | --- | --- | --- |\n")
	for a := 0; a < 3; a++ {
		for c := a; c < 3; c++ {
			bucket := details[a][c]
			r := bucket[0]
			reason := map[string]string{"shifts": "再少一张可能改变班次", "paths+shifts+evidence": "再少一张可能影响班次或运输覆盖", "drainage_shift": "排水已从两班变为通用交接", "transport_missing": "运输线已缺失，排水复核提示也改变"}[r.reason()]
			fmt.Fprintf(&b, "| %c + %c | %d | %s | %s | %s |\n", 'A'+a, 'A'+c, len(bucket), []string{"同批", "排水班次改变", "缺少运输线"}[r.now], r.state, reason)
		}
	}
	b.WriteString("\n## 同批为何也会暂停\n\n")
	b.WriteString("普通比较判断当前能否沿用旧批。逐单检查判断从当前批次再少一张会怎样。第一次删单后，每批余下 11 张。其中 3 张与已删工单同组，再删其中任意一张都会改变候选。因此 12 个剩余批次全部收到 `changed` 提示并暂停导出。这些提示已用实测双删结果逐一核对。\n\n")
	fmt.Fprintf(&b, "只剩 10 张时，有 %d 种组合的当前候选相同，逐单检查给出 `changed`。另有 %d 种在普通比较时已经需要复核，因此保留原原因并给出 `deferred`。未另行穷举三张同时丢失的输入。\n\n", d.states["changed"], d.states["deferred"])
	fmt.Fprintf(&b, "两种模式共核对 %d 对公开报告。带附加列的表启用自动精简，只移除其 `minimization` 说明后，报告其余字节完全相同。凡实际导出，ZIP 均与完整基准逐字节相同。整轮包含建立基准，共 %d 次本机调用。\n\n", len(s.rows)*2, s.calls)
	fmt.Fprintf(&b, "完整基准的批次摘要为 `%s`。组合数仅适用于这两份合成样本，不能当作实际企业缺单概率或防御效果。\n", s.base)
	return b.Bytes()
}

func run() error {
	runtime.GOMAXPROCS(1)
	name := "renew"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := flag.String("binary", filepath.Join("..", "bin", name), "trusted local renew v0.4.0")
	check := flag.Bool("check", false, "run assertions and print only a summary")
	detail := flag.Bool("csv", false, "print CSV instead of Markdown")
	save := flag.String("save-csv", "", "also write details to a new CSV file")
	flag.Parse()
	if *bin == "" || flag.NArg() != 0 || *check && (*detail || *save != "") || *detail && *save != "" {
		return errors.New("select only one of -check, -csv, or -save-csv")
	}
	path, err := filepath.Abs(*bin)
	if err != nil {
		return err
	}
	s, err := measure(path)
	if err != nil {
		return err
	}
	if *check {
		fmt.Printf("paircheck: %d masks, %d report pairs, %d local calls passed\n", len(s.rows), 2*len(s.rows), s.calls)
		return nil
	}
	if *save != "" {
		f, e := os.OpenFile(*save, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(csvRows(s))
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
	}
	out := markdown(s)
	if *detail {
		out = csvRows(s)
	}
	_, err = os.Stdout.Write(out)
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
