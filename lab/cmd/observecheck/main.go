// Command observecheck compares two trusted local stdio commands on
// synthetic, predetermined handovers. There is no live input or network.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func markdown(data []reference) []byte {
	var out bytes.Buffer
	scripts := cases()
	var lines, replies, reads, early, follow, archives int
	fmt.Fprint(&out, "# 交班观测能说明什么\n\n[验证方法](../docs/observecheck.md) · [独立测试程序](../cmd/observecheck)\n\n")
	fmt.Fprint(&out, "固定的例行交班也会留下“归档 → 回查 → 接续”三步记录。它能说明同一设备组的操作次序，无法单独判断操作者的身份、意图或是否依赖回执做决定。\n\n")
	fmt.Fprintf(&out, "下表每个脚本只计一次。分别使用 MCP %s 和 %s 执行，逐字节比对普通交接台与开启观测后的标准输出，并核对事件文件和离线回放的完整报告。\n\n", versions[0], versions[1])
	fmt.Fprintln(&out, "| 脚本 | 设备 | 输入行 | 登记 | 归档 | 回查 | 重试 | 拒绝 | 首次提前读 | 随后接续 | 结束状态 |")
	fmt.Fprintln(&out, "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
	for i, ref := range data {
		s, t := scripts[i], ref.Summary
		fmt.Fprintf(&out, "| %s | %s | %d | %d | %d | %d | %d | %d | %d | %d | %s |\n", s.name, []string{"泵组", "矿卡"}[s.flow], ref.Footer.Lines, t.Decisions, t.Archives, t.Reads, t.Replays, t.Refused, t.Early, t.Followed, t.Phase)
		lines += ref.Footer.Lines
		replies += ref.Footer.Lines - t.Silent
		reads += t.Reads
		early += t.Early
		follow += t.Followed
		archives += t.Archives
	}
	fmt.Fprintf(&out, "\n每种协议合计 %d 行输入、%d 行回复，%d 次归档、%d 次成功回查。其中 %d 次在同组接续单首次登记前读到了前单归档，%d 次随后接续。主动停止和达到额度后仍可读，但已不能继续登记。\n\n", lines, replies, archives, reads, early, follow)
	fmt.Fprint(&out, "## 逐条复核\n\n行号从各自脚本的第一条初始化消息开始，包含不回复的通知。表中每条链只取首次符合条件的回查和同组接续单的首次成功登记。最后一列表示新单是否因退回多出一份复核记录。\n\n")
	fmt.Fprintln(&out, "| 脚本 | 组序 | 前单 → 新单 | 归档行 | 回查行 | 接续行 | 携带复核记录 |")
	fmt.Fprintln(&out, "| --- | ---: | --- | ---: | ---: | ---: | --- |")
	for i, r := range data {
		for _, c := range r.Chains {
			carried := "否"
			if c.Carried {
				carried = "是"
			}
			fmt.Fprintf(&out, "| %s | %d | %d → %d | %d | %d | %d | %s |\n", scripts[i].name, c.Slot, c.Job, c.Next, c.Archive, c.Read, c.Resume, carried)
		}
	}
	fmt.Fprint(&out, "\n重试不会替代主动回查。别组先登记、重复读和回执后来过期都不会抹掉先前已经成立的提前回查。接续单已经开始工作后再读前单，只增加成功回查次数。\n\n")
	fmt.Fprint(&out, "另将例行交班的客户端名称、版本、请求编号和元数据换成另一组固定合成值。观测事件、HTML 报告和回放结果的字节摘要保持一致。检查未发现预设标记。这只覆盖所列输入，不能据此保证任意文本都不会泄露。\n")
	return out.Bytes()
}

func run() error {
	local := func(name string) string {
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		return filepath.Join("..", "bin", name)
	}
	adapter := flag.String("adapter", local("adapt"), "trusted local adapter executable")
	binary := flag.String("binary", local("rotation"), "trusted local rotation executable")
	observer := flag.String("observer", local("observe"), "trusted local observer executable")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("no external inputs accepted")
	}
	for _, p := range []*string{adapter, binary, observer} {
		if strings.TrimSpace(*p) == "" {
			return errors.New("missing local executable")
		}
		path, e := filepath.Abs(*p)
		if e != nil {
			return e
		}
		*p = path
	}
	dir, e := os.MkdirTemp("", "OBS_PATH_")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	fixtures, e := prepare(ctx, *adapter, dir)
	if e != nil {
		return e
	}
	q := suite{dir: dir, binary: *binary, observer: *observer}
	data, e := q.measure(ctx, fixtures)
	if e != nil {
		return e
	}
	_, e = os.Stdout.Write(markdown(data))
	return e
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "observecheck:", err)
		os.Exit(1)
	}
}
