// Command mincheck compares opt-in CSV column minimization with manually
// selected event columns, using only local, synthetic, fixed business data.
package main

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func table(s summary) error {
	w := csv.NewWriter(os.Stdout)
	_ = w.Write([]string{"id", "condition", "base", "expected", "without_minimize", "with_minimize", "want_classes", "observed_classes", "sensitivity", "public_equal", "zip_written", "zip_equal", "issues"})
	for _, o := range s.rows {
		expected, found, eq, bundle := "-", "-", "-", "-"
		if o.paired() {
			expected, found = o.want.String(), o.found.String()
			eq = strconv.FormatBool(o.samePublic)
			if o.status != "review" {
				bundle = strconv.FormatBool(o.sameZIP)
			}
		}
		_ = w.Write([]string{o.id, o.title, o.form.base, o.status, o.strict, o.actual, expected, found, o.check, eq, strconv.FormatBool(o.written), bundle, strings.Join(o.issues, " / ")})
	}
	w.Flush()
	return w.Error()
}

func markdown(s summary) {
	fmt.Println("# 自动精简与手工选列对照")
	fmt.Printf("\n共 %d 个固定条件，%d 个符合预期。%d 个成对条件中，%d 个 ZIP 逐字节相同，%d 个需要复核。\n\n", len(s.rows), len(s.rows)-s.failed, s.paired, s.identical, s.held)
	fmt.Printf("整套串行调用 %d 次，包含 %d 个不重复的手工对照。", s.calls, s.controls)
	if s.historical != 0 {
		fmt.Printf("其中 %d 个手工对照另用历史版本复核，公开报告和 ZIP 均相同。", s.historical)
	}
	fmt.Print("\n\n| 组别 | 验证内容 | 条件 | 符合预期 |\n| --- | --- | ---: | ---: |\n")
	for i, text := range []string{"逐项精确列名", "四行业、码表、跨批、逐单检查和合法边界", "普通入口、近似名、重复或额外字段", "坏单、坏格式与超限", "保留名称被指定为映射来源"} {
		group := byte('A' + i)
		total, passed := 0, 0
		for _, o := range s.rows {
			if o.id[0] == group {
				total++
				if len(o.issues) == 0 {
					passed++
				}
			}
		}
		fmt.Printf("| %c | %s | %d | %d |\n", group, text, total, passed)
	}
	fmt.Print("\n| 条件 | 业务变化 | 精简命中 | 联合删单检查 | 决定 | 核验 |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, o := range s.rows {
		if o.id[0] == 'B' || len(o.issues) > 0 {
			state, msg := o.check, "通过"
			if state == "" {
				state = "—"
			}
			if len(o.issues) != 0 {
				msg = strings.Join(o.issues, " / ")
			}
			fmt.Printf("| %s | %s | %s | %s | %s | %s |\n", o.id, o.title, o.found, state, o.actual, msg)
		}
	}
	fmt.Print("\n只对照固定合成输入。结果不能证明匿名性，也不能说明其他列中没有个人信息。\n")
}

func main() {
	runtime.GOMAXPROCS(1)
	name := "renew"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := flag.String("binary", filepath.Join("..", "bin", name), "trusted local renew v0.4.0")
	previous := flag.String("previous", "", "optional local renew v0.3.0 for clean controls")
	check := flag.Bool("check", false, "assert and print the summary only")
	asCSV := flag.Bool("csv", false, "print individual rows as CSV")
	flag.Parse()
	if err := execute(*bin, *previous, *check, *asCSV); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func execute(bin, previous string, check, asCSV bool) error {
	if bin == "" || flag.NArg() > 0 || check && asCSV {
		return errors.New("choose -check or -csv separately with no positional inputs")
	}
	bin, err := filepath.Abs(bin)
	if err != nil {
		return err
	}
	if previous != "" {
		previous, err = filepath.Abs(previous)
		if err != nil {
			return err
		}
		if previous == bin {
			return errors.New("previous and current executable must differ")
		}
	}
	s, err := measure(bin, previous)
	if err != nil {
		return err
	}
	if asCSV {
		if err := table(s); err != nil {
			return err
		}
	} else if !check {
		markdown(s)
	}
	for _, o := range s.rows {
		if len(o.issues) > 0 {
			fmt.Fprintf(os.Stderr, "%s expected %s, found %s/%s (%s)\n", o.id, o.status, o.strict, o.actual, strings.Join(o.issues, ", "))
		}
	}
	if s.failed != 0 {
		return errors.New("minimization checks failed")
	}
	if check {
		fmt.Printf("mincheck: %d conditions, %d manual pairs, %d ZIP matches, %d reviews, %d previous controls, %d local calls passed\n", len(s.rows), s.paired, s.identical, s.held, s.historical, s.calls)
	}
	return nil
}
