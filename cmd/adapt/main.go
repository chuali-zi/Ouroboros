// Command adapt compiles a local, bounded business sample into a synthetic
// v0.6.0 profile. It does not start the visitor service or accept connections.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

const version = "v0.4.0"

var (
	errRead  = errors.New("无法读取本机样本，请选择普通文件或使用标准输入")
	errWrite = errors.New("无法写入新目录，请另选一个尚不存在的输出位置")
	errUsage = errors.New("参数无效，使用 -h 查看用法")
)

func read(name string, stdin io.Reader) ([]byte, error) {
	if name != "-" {
		info, e := os.Stat(name)
		if e != nil || !info.Mode().IsRegular() {
			return nil, errRead
		}
		if info.Size() > adapt.MaxBytes {
			return nil, adapt.ErrLimit
		}
		f, e := os.Open(name)
		if e != nil {
			return nil, errRead
		}
		defer f.Close()
		stdin = f
	}
	raw, e := io.ReadAll(io.LimitReader(stdin, adapt.MaxBytes+1))
	if e != nil {
		return nil, errRead
	}
	return raw, nil
}

func save(dir string, profile, report []byte) error {
	if os.Mkdir(dir, 0700) != nil {
		return errWrite
	}
	var created []string
	done := false
	defer func() {
		if !done {
			for _, f := range created {
				_ = os.Remove(f)
			}
			_ = os.Remove(dir)
		}
	}()
	for _, part := range []struct {
		name string
		body []byte
	}{{"scenario.json", profile}, {"review.json", report}} {
		file := filepath.Join(dir, part.name)
		f, e := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return errWrite
		}
		created = append(created, file)
		_, e = f.Write(part.body)
		if errors.Join(e, f.Close()) != nil {
			return errWrite
		}
	}
	done = true
	return nil
}

func run(args []string, in io.Reader, out io.Writer) error {
	f := flag.NewFlagSet("adapt", flag.ContinueOnError)
	// Never echo unrecognized arguments, paths or source values.
	f.SetOutput(io.Discard)
	src := f.String("input", "-", "local CSV or JSON")
	dest := f.String("out", "fitted", "new directory or -")
	industry := f.String("sector", "auto", "catalog sector")
	variant := f.Int("variant", 1, "synthetic variant 1..9999")
	scope := f.Int("scope", 0, "one-based workflow number; zero selects all")
	preview := f.Bool("preview", false, "print review JSON only")
	columns := f.Bool("columns", false, "inspect column roles from a header only")
	skeleton := f.Bool("skeleton", false, "print a canonical empty CSV header")
	v := f.Bool("version", false, "show version")
	if e := f.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			_, e = fmt.Fprintln(out, "adapt [-input sample.csv] [-out NEW_DIR] [-preview] [-sector auto|mining|logistics|manufacturing|medical] [-variant 1..9999] [-scope N]\nadapt [-input header.csv] (-columns | -skeleton)\n表头预检只接受一行 CSV 列名或仅含 columns 的 JSON 对象。-columns 输出列用途 JSON，-skeleton 输出空白 CSV 表头。两者均写到标准输出，不能与生成参数混用。\n输入为本地 CSV、JSON 对象数组或字段名列表。-input - 从标准输入读取。-preview 仅输出复核报告。-out - 仅输出场景。默认新建 fitted 目录，包含 scenario.json 和 review.json。多条流程时 -preview 输出清单，-scope N 只选第 N 条。无网络请求。")
			return e
		}
		return errUsage
	}
	// Inspect explicit flags, including defaults. A disabled or conflicting
	// preflight flag must never fall through to a real table import.
	var modes int
	var generation bool
	f.Visit(func(x *flag.Flag) {
		switch x.Name {
		case "columns", "skeleton":
			modes++
		case "input":
		default:
			generation = true
		}
	})
	if modes != 0 {
		if modes != 1 || generation || f.NArg() != 0 || !(*columns || *skeleton) {
			return errUsage
		}
		raw, e := read(*src, in)
		if e != nil {
			return e
		}
		plan, e := adapt.PlanColumns(raw)
		clear(raw)
		if e != nil {
			return e
		}
		b := []byte(plan.Skeleton)
		if *columns {
			b, e = json.MarshalIndent(plan, "", "  ")
			if e != nil {
				return adapt.ErrInternal
			}
			b = append(b, '\n')
		}
		if n, e := out.Write(b); e != nil || n != len(b) {
			return errWrite
		}
		return nil
	}
	if *v {
		_, e := fmt.Fprintln(out, "Ouroboros Adapt", version)
		return e
	}
	if f.NArg() != 0 || *variant < 1 || *variant > 9999 || *dest == "" {
		return errUsage
	}
	raw, e := read(*src, in)
	if e != nil {
		return e
	}
	all, e := adapt.AnalyzeAll(raw, *industry)
	clear(raw)
	if e != nil {
		return e
	}
	if *scope < 0 || *scope > len(all) {
		return adapt.ErrScope
	}
	if *scope == 0 && len(all) > 1 {
		return grouped(all, *variant, *dest, *preview, out)
	}
	result, e := all[max(*scope, 1)-1].Render(*variant)
	if e != nil {
		return e
	}
	b, e := result.Review()
	if e != nil {
		return adapt.ErrInternal
	}
	switch {
	case *preview:
		_, e = out.Write(b)
	case *dest == "-":
		_, e = out.Write(result.Scenario)
	default:
		if e = save(*dest, result.Scenario, b); e != nil {
			return e
		}
		_, e = fmt.Fprintf(out, "已生成 %s · %s · %d 张合成工单\nscenario.json 供产品读取，review.json 供防守方复核。\n", result.Report.Industry, result.Report.Scenario, result.Report.Roots)
	}
	if e != nil {
		return errWrite
	}
	return nil
}

func main() {
	if e := run(os.Args[1:], os.Stdin, os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
