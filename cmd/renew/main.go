// Command renew makes a new local candidate from an authorized sample
// and compares it to a complete synthetic baseline. It never changes the
// baseline, contacts a service or starts a listener.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/intake"
	"github.com/chuali-zi/Ouroboros/internal/renew"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

const version = "Ouroboros Renew v0.4.0"

const usage = `衔尾蛇 · 跨批复核 v0.4.0
  renew -input 新样本 [-base 旧批目录或ZIP] [-expect 旧批完整摘要] [-events [-mapping 码表.json] [-minimize] [-sensitivity]]
        [-variant 合成变体] [-json] [-out 新目录或配合-zip的新文件] [-zip]

输入 - 表示从标准输入读取。默认仅在本地复核，未提供旧批时按首批准备。
-events 使用完整闭单事件 CSV，支持事件时间或大序号。
-mapping 配合 -events 使用。本机码表将指定列名和类别编码精确对应到标准词。
-minimize 配合 -events 使用。去掉指定的人员、联系方式和备注列，在本批内临时换号。
-sensitivity 配合 -events 使用。少任一整单导致变化或检查超限时，暂停导出。
变体 0 继承旧批，首批默认 1。仅写新位置。退出码 3 表示暂停沿用。
请先确认同一业务来源。输出仅供授权人员复核，不会自动上线。`

var (
	errArgs   = errors.New("参数不完整或有重复，请使用 renew -h 查看说明")
	errSource = errors.New("无法读取样本，请选取符合上限的本机普通文件或标准输入")
	errOut    = errors.New("无法写入结果，请选择新的本机位置")
)

type options struct {
	input, base, out, mapping string
	json, zip                 bool
	renew.Options
}

func parse(args []string) (options, error) {
	var opt options
	fs := flag.NewFlagSet("renew", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opt.input, "input", "", "")
	fs.StringVar(&opt.base, "base", "", "")
	fs.StringVar(&opt.out, "out", "", "")
	fs.StringVar(&opt.mapping, "mapping", "", "")
	fs.StringVar(&opt.Expect, "expect", "", "")
	fs.IntVar(&opt.Variant, "variant", 0, "")
	fs.BoolVar(&opt.json, "json", false, "")
	fs.BoolVar(&opt.zip, "zip", false, "")
	fs.BoolVar(&opt.Events, "events", false, "")
	fs.BoolVar(&opt.Minimize, "minimize", false, "")
	fs.BoolVar(&opt.Sensitivity, "sensitivity", false, "")
	if e := fs.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return options{}, flag.ErrHelp
		}
		return options{}, errArgs
	}
	// Count option tokens, taking special care with values beginning in '-'.
	// In particular a repeated -base must never disable the comparison.
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		k, _, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(args[i], "-"), "-"), "=")
		if k == "" || seen[k] {
			return options{}, errArgs
		}
		seen[k] = true
		if !hasValue && k != "events" && k != "sensitivity" && k != "minimize" && k != "zip" && k != "json" {
			i++
		}
	}
	if fs.NArg() != 0 || opt.input == "" || seen["base"] && opt.base == "" || seen["out"] && opt.out == "" ||
		(seen["sensitivity"] || seen["minimize"]) && !opt.Events || seen["mapping"] && (!opt.Events || opt.mapping == "" || opt.mapping == "-") ||
		opt.zip && opt.out == "" || seen["expect"] && (opt.base == "" || len(opt.Expect) != 64) {
		return options{}, errArgs
	}
	return opt, nil
}

func bounded(r io.Reader, n int64) ([]byte, error) {
	buf, e := io.ReadAll(io.LimitReader(r, n+1))
	if e != nil {
		return nil, errSource
	}
	if int64(len(buf)) > n {
		return nil, adapt.ErrLimit
	}
	return buf, nil
}

func readFile(name string, n int64) ([]byte, error) {
	info, e := os.Lstat(name)
	if e != nil || !info.Mode().IsRegular() {
		return nil, errSource
	}
	if info.Size() > n {
		return nil, adapt.ErrLimit
	}
	f, e := os.Open(name)
	if e != nil {
		return nil, errSource
	}
	defer f.Close()
	now, e := f.Stat()
	if e != nil || !now.Mode().IsRegular() || !os.SameFile(info, now) {
		return nil, errSource
	}
	return bounded(f, n)
}

func anchor(name string) (renewio.Files, error) {
	if name == "" {
		return nil, nil
	}
	st, e := os.Lstat(name)
	if e != nil {
		return nil, renew.ErrBaseline
	}
	name = filepath.Clean(name)
	normalized, e := os.Lstat(name)
	if e != nil || !os.SameFile(st, normalized) {
		return nil, renew.ErrBaseline
	}
	if st.IsDir() {
		return renewio.Read(name)
	}
	z, e := readFile(name, 600<<10)
	if e != nil {
		return nil, renew.ErrBaseline
	}
	return renewio.Unpack(z)
}

// Creating an entry inside the old directory would invalidate its
// exact membership even if no file were overwritten. Compare physical
// parent identities, including when one spelling uses an ancestor alias.
// As for renewio.Read/Write, the operator controls the parent hierarchy
// and keeps it stable while comparing and exporting.
func destination(name, base string, flows int) (string, error) {
	canonical := filepath.Clean(name)
	parent, e := os.Lstat(filepath.Dir(canonical))
	if e != nil || !parent.IsDir() {
		return "", errOut
	}
	rawDir, leaf := filepath.Split(name)
	if leaf == "" || leaf == "." || leaf == ".." {
		return "", errOut
	}
	if rawDir == "" {
		rawDir = "."
	}
	original, e := os.Stat(rawDir)
	if e != nil || !os.SameFile(parent, original) {
		return "", errOut
	}
	if base == "" {
		return canonical, nil
	}
	base = filepath.Clean(base)
	root, e := os.Lstat(base)
	if e != nil {
		return "", errOut
	}
	if root.Mode().IsRegular() {
		return canonical, nil
	}
	if !root.IsDir() || os.SameFile(root, parent) {
		return "", errOut
	}
	if flows > 1 {
		for i := 1; i <= flows; i++ {
			child, e := os.Lstat(filepath.Join(base, fmt.Sprintf("flow-%02d", i)))
			if e != nil || !child.IsDir() || os.SameFile(parent, child) {
				return "", errOut
			}
		}
	}
	return canonical, nil
}

func exportZip(name string, files renewio.Files) error {
	z, e := renewio.Pack(files)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errOut
	}
	original, statErr := f.Stat()
	n, writeErr := f.Write(z)
	closeErr := f.Close()
	if statErr != nil || writeErr != nil || closeErr != nil || n != len(z) {
		if now, e := os.Lstat(name); e == nil && statErr == nil && os.SameFile(now, original) {
			_ = os.Remove(name)
		}
		return errOut
	}
	return nil
}

func summary(r renew.Report) []byte {
	var out bytes.Buffer
	fmt.Fprintf(&out, "跨批复核 · %s\n", map[string]string{"initial": "已准备首批，需人工复核", "same": "合成文件一致", "variant": "仅更换合成变体", "review": "暂停沿用，旧批保持不变"}[r.Status])
	if m := r.Minimization; m != nil {
		var removed []string
		if m.People {
			removed = append(removed, "人员")
		}
		if m.Contact {
			removed = append(removed, "联系方式")
		}
		if m.Notes {
			removed = append(removed, "备注")
		}
		if len(removed) == 0 {
			fmt.Fprintln(&out, "自动精简 · 未命中可去除的附带列，已在本批内临时换号。")
		} else {
			fmt.Fprintln(&out, "自动精简 · 已去除"+strings.Join(removed, "、")+"列，已在本批内临时换号。")
		}
		fmt.Fprintln(&out, "仅按指定列名处理，仍需核对来源、编号范围和剩余字段。")
	}
	if s := r.Sensitivity; s != nil {
		fmt.Fprintln(&out, "少一张会怎样 ·", s.Summary())
	}
	for _, s := range r.Reasons {
		fmt.Fprintf(&out, "· %s\n", s)
	}
	printFlow := func(label string, f renew.Flow) {
		fmt.Fprintf(&out, "%s %02d  %s · %s · %s\n", label, f.Index, f.Industry, strings.Join(f.Equipment, "、"), strings.Join(f.Stages, " → "))
		fmt.Fprintf(&out, "         %s · %s · 每次核对 %d 份 · 上限 %d · 变体 %d\n", f.Load, f.Shifts, f.PerCheck, f.MaxPending, f.Variant)
		for _, s := range f.Notes {
			fmt.Fprintf(&out, "         %s\n", s)
		}
	}
	for _, m := range r.Matches {
		fmt.Fprintln(&out)
		if m.From > 0 {
			printFlow("旧", r.Before[m.From-1])
		}
		if m.To > 0 {
			printFlow("新", r.After[m.To-1])
		}
		for _, s := range m.Changes {
			fmt.Fprintf(&out, "  %s\n", s)
		}
	}
	fmt.Fprintln(&out)
	if r.BaselineSHA != "" {
		fmt.Fprintf(&out, "旧批 SHA-256  %s\n", r.BaselineSHA)
	}
	fmt.Fprintf(&out, "新批 SHA-256  %s\n", r.CandidateSHA)
	fmt.Fprintln(&out, "仅核对合成产物。同一来源、完整性与适用性仍需人工确认。")
	return out.Bytes()
}

func run(args []string, in io.Reader, out io.Writer) (int, error) {
	if len(args) == 1 && (args[0] == "-version" || args[0] == "--version") {
		if _, e := fmt.Fprintln(out, version); e != nil {
			return 1, errOut
		}
		return 0, nil
	}
	o, e := parse(args)
	if errors.Is(e, flag.ErrHelp) {
		if _, e = fmt.Fprintln(out, usage); e != nil {
			return 1, errOut
		}
		return 0, nil
	}
	if e != nil {
		return 2, e
	}
	old, e := anchor(o.base)
	if e != nil {
		return 1, e
	}
	if o.mapping != "" {
		o.Mapping, e = readFile(o.mapping, intake.MaxMapping)
		if e != nil || len(o.Mapping) == 0 {
			return 1, errSource
		}
		defer clear(o.Mapping)
	}
	var raw []byte
	if o.input == "-" {
		raw, e = bounded(in, adapt.MaxBytes)
	} else {
		raw, e = readFile(o.input, adapt.MaxBytes)
	}
	if e != nil {
		return 1, e
	}
	defer clear(raw)
	report, files, e := renew.Run(raw, old, o.Options)
	if e != nil {
		return 1, e
	}
	var result []byte
	if o.json {
		result, e = json.MarshalIndent(report, "", "  ")
		if e != nil {
			return 1, errOut
		}
		result = append(result, '\n')
	} else {
		result = summary(report)
	}
	if o.out != "" && report.Exportable {
		o.out, e = destination(o.out, o.base, len(report.Before))
		if e != nil {
			return 1, e
		}
		if o.zip {
			e = exportZip(o.out, files)
		} else {
			e = renewio.Write(o.out, files)
		}
		if e != nil {
			return 1, e
		}
		if !o.json {
			result = append(result, "已另存本机候选。请在使用前复核。\n"...)
		}
	}
	if n, e := out.Write(result); e != nil || n != len(result) {
		return 1, errOut
	}
	if !report.Exportable {
		return 3, nil
	}
	return 0, nil
}

func main() {
	code, e := run(os.Args[1:], os.Stdin, os.Stdout)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
	}
	os.Exit(code)
}
