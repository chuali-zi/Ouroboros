// Command observe provides an opt-in, local-only audit trail for the same
// bounded handover tools as rotation -mcp. Normal stdout is exclusively
// the protocol channel. The defender chooses a separate capture directory.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/watch"
	"github.com/chuali-zi/Ouroboros/internal/watchreport"
)

const version = "Ouroboros Observe v0.1.0"
const usage = `observe -mcp -scenario scenario.json -review review.json -dir private-dir [-limit 64]
observe -replay events.jsonl -scenario scenario.json -review review.json [-html]

防守方本机观测。使用已复核的合成场景与报告，输入文件须为普通文件。
-mcp    每次在指定的现有私有目录内创建一个 session-* 子目录。
        只保存受控动作 events.jsonl。输入正常关闭且复算通过后生成 report.html。
        须由客户端限制运行时长和进程数。每个会话限 1 至 64 笔登记。
-replay 在标准输出打印复算 JSON，-html 改为 HTML。文件摘要不能证明来源。
不需要观测时直接使用 rotation -mcp。`

var (
	errUsage = errors.New("观测参数无效，请使用 observe -h 查看说明")
	errFile  = errors.New("请检查文件类型、大小与读取权限")
	errDir   = errors.New("请指定本机现有私有目录并确保可写入")
	errSave  = errors.New("无法保存完整本机记录或报告")
	errPrint = errors.New("无法输出本机结果")
)

// Only operator-supplied paths are ever read. File selection happens
// before the first protocol message and is never a tool operation.
func readFile(path string, maxBytes int) ([]byte, error) {
	before, e := os.Lstat(path)
	if e != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > int64(maxBytes) {
		return nil, errFile
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errFile
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return nil, errFile
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if e != nil || len(b) == 0 || len(b) > maxBytes || int64(len(b)) != before.Size() {
		clear(b)
		return nil, errFile
	}
	return b, nil
}

func write(w io.Writer, b []byte) error {
	if n, e := w.Write(b); e != nil || n != len(b) {
		return errPrint
	}
	return nil
}

// Make the HTML visible only once all bytes have been written. The
// session directory is fresh and private and the target name is fixed.
func publish(dir string, data []byte) error {
	tmp, e := os.CreateTemp(dir, ".report-*")
	if e != nil {
		return errSave
	}
	name := tmp.Name()
	defer os.Remove(name)
	werr := write(tmp, data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(name, filepath.Join(dir, "report.html")) != nil {
		return errSave
	}
	return nil
}

func record(dir string, scenario, review []byte, limit int, in io.Reader, out io.Writer) error {
	if limit < 1 || limit > watch.MaxLimit {
		return watch.ErrLimit
	}
	root, err := os.Lstat(dir)
	if err != nil || !root.IsDir() {
		return errDir
	}
	path, err := os.MkdirTemp(dir, "session-")
	if err != nil {
		return errDir
	}
	name := filepath.Join(path, "events.jsonl")
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		_ = os.Remove(path)
		return errSave
	}
	summary, err := watch.Capture(scenario, review, limit, in, out, file)
	closeErr := file.Close()
	if err != nil {
		// Remove an empty capture from a startup refusal. Keep any
		// partial stream so its missing footer remains detectable.
		if info, e := os.Lstat(name); e == nil && info.Size() == 0 {
			_ = os.Remove(name)
			_ = os.Remove(path)
		}
		return err
	}
	if closeErr != nil {
		return errSave
	}
	page, err := watchreport.Render(summary)
	if err != nil {
		return errSave
	}
	return publish(path, page)
}

func replay(file string, scenario, review []byte, asHTML bool, out io.Writer) error {
	raw, err := readFile(file, watch.MaxBytes)
	if err != nil {
		return err
	}
	defer clear(raw)
	r, err := watch.Replay(scenario, review, raw)
	if err != nil {
		return err
	}
	if asHTML {
		b, e := watchreport.Render(r)
		if e != nil {
			return errPrint
		}
		return write(out, b)
	}
	if json.NewEncoder(out).Encode(r) != nil {
		return errPrint
	}
	return nil
}

func run(args []string, in io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet("observe", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	scenario := flags.String("scenario", "", "verified synthetic scenario")
	review := flags.String("review", "", "paired local report")
	protocol := flags.Bool("mcp", false, "serve a local observed MCP session")
	dir := flags.String("dir", "", "private parent for new session directory")
	limit := flags.Int("limit", watch.MaxLimit, "decision budget")
	file := flags.String("replay", "", "offline trace to verify")
	html := flags.Bool("html", false, "write offline replay as HTML")
	v := flags.Bool("version", false, "show version")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return write(out, []byte(usage+"\n"))
		}
		return errUsage
	}
	if flags.NArg() != 0 {
		return errUsage
	}
	if *v {
		if flags.NFlag() != 1 {
			return errUsage
		}
		return write(out, []byte(version+"\n"))
	}
	provided := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { provided[f.Name] = true })
	if *scenario == "" || *review == "" || *protocol == (*file != "") ||
		(*protocol && (*dir == "" || provided["html"] || provided["replay"])) ||
		(!*protocol && (provided["dir"] || provided["limit"] || provided["mcp"])) {
		return errUsage
	}
	s, e := readFile(*scenario, scene.MaxConfigBytes)
	if e != nil {
		return e
	}
	defer clear(s)
	r, e := readFile(*review, scene.MaxConfigBytes)
	if e != nil {
		return e
	}
	defer clear(r)
	if *protocol {
		return record(*dir, s, r, *limit, in, out)
	}
	return replay(*file, s, r, *html, out)
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
