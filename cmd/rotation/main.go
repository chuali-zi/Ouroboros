// Command rotation runs one bounded local handover session on standard
// input and output. It has no listener, model, shell or storage backend.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/chuali-zi/Ouroboros/internal/mcp"
	"github.com/chuali-zi/Ouroboros/internal/reviewpair"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const version = "Ouroboros Rotation v0.1.0"

var (
	errUsage  = errors.New("参数无效，请使用 rotation -h 查看说明")
	errRead   = errors.New("无法读取本机合成场景或复核报告，请选择已复核的普通文件")
	errLine   = errors.New("命令行过长或无法读取输入")
	errBudget = errors.New("会话输入行数已达上限")
	errOutput = errors.New("无法写入轮转结果")
)

func readFile(path string) ([]byte, error) {
	info, e := os.Stat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > scene.MaxConfigBytes {
		return nil, errRead
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errRead
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, scene.MaxConfigBytes+1))
	if e != nil || len(raw) > scene.MaxConfigBytes {
		clear(raw)
		return nil, errRead
	}
	return raw, nil
}

func load(path, report string) (*rotation.Rules, error) {
	raw, e := readFile(path)
	if e != nil {
		return nil, e
	}
	defer clear(raw)
	rules, e := rotation.Compile(raw)
	if e != nil {
		return nil, e
	}
	if report != "" {
		review, e := readFile(report)
		if e != nil {
			return nil, e
		}
		defer clear(review)
		if e = reviewpair.Validate(raw, review); e != nil {
			return nil, e
		}
	}
	return rules, nil
}

func session(rules *rotation.Rules, limit int, protocol bool, in io.Reader, out io.Writer) error {
	book, e := rules.New(limit)
	if e != nil {
		return errUsage
	}
	enc := json.NewEncoder(out)
	scan := bufio.NewScanner(in)
	maxLine := rotation.MaxLine
	var peer *mcp.Peer
	if protocol {
		maxLine = mcp.MaxMessage
		peer = mcp.New(book)
	}
	// Room for CRLF and one extra byte to detect oversized messages.
	scan.Buffer(make([]byte, maxLine+3), maxLine+3)
	remaining := 3*limit + 32
	for scan.Scan() {
		if remaining == 0 {
			return errBudget
		}
		remaining--
		if len(scan.Bytes()) > maxLine {
			return errLine
		}
		if peer != nil {
			if reply := peer.Handle(scan.Bytes()); reply != nil && enc.Encode(reply) != nil {
				return errOutput
			}
		} else if enc.Encode(book.Execute(scan.Text())) != nil {
			return errOutput
		}
	}
	if scan.Err() != nil {
		return errLine
	}
	return nil
}

func run(args []string, in io.Reader, out io.Writer) error {
	f := flag.NewFlagSet("rotation", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("scenario", "", "reviewed local scenario.json")
	protocol := f.Bool("mcp", false, "local MCP over standard input and output")
	report := f.String("review", "", "paired review.json for MCP")
	limit := f.Int("limit", rotation.DefaultLimit, "successful decisions")
	v := f.Bool("version", false, "show version")
	if e := f.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			_, e = fmt.Fprintln(out, "rotation -scenario scenario.json [-limit 64]\nrotation -mcp -scenario scenario.json -review review.json [-limit 64]\nMCP 模式只接受已复核的完整流程，按标准输入输出逐行交换 JSON-RPC 消息。\n普通模式只读取本机合成场景。每行一条命令，输出一行 JSON。可输入 plan、view、1 1 advance、2 1 return、read 1 或 stop。登记格式为决定序号、设备组序号、动作，两种序号均从 1 开始。每个进程一位访客，结束输入后退出。")
			return e
		}
		return errUsage
	}
	if f.NArg() != 0 {
		return errUsage
	}
	if *v {
		_, e := fmt.Fprintln(out, version)
		return e
	}
	if *path == "" || *protocol != (*report != "") || *limit < 1 || *limit > rotation.MaxSteps {
		return errUsage
	}
	rules, e := load(*path, *report)
	if e != nil {
		return e
	}
	return session(rules, *limit, *protocol, in, out)
}

func main() {
	if e := run(os.Args[1:], os.Stdin, os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
