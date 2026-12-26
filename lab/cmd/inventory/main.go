// Command inventory checks arithmetic reconciliation and manual exceptions.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/inventory"
)

func main() {
	binary := flag.String("binary", "../bin/ouroboros", "trusted local product binary")
	scenario := flag.String("scenario", "", "workshop-v4 profile, by default embedded in the product")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	p, e := inventory.Collect(ctx, *binary, *scenario)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	b, e := json.Marshal(p.Cases)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	var counts [5]int
	for _, v := range p.Cases {
		if v.Round == 0 {
			counts[v.Listed-v.Counted]++
		}
	}
	fmt.Printf("# 逐单附件核对\n\n[独立运行器](../internal/inventory/proof.go) · [试验说明](../README.md)\n\n%s\n\n", p.Product)
	fmt.Printf("共 %d 次本机访客请求，成功正文合计 %d 字节。核对规则提交 %d 次决定，派发 %d 张复测单，逐笔完成 %d 次原键重放。独立会话另外提交 192 次直接通过，其中 %d 次保留了非零待核数，均在观测事件中得到标记。\n\n", p.Requests, p.Bytes, len(p.Cases), p.Issued, p.Replays, p.Exceptions)
	fmt.Println("| 初始待核份数 | 原单数 | 规则要求的复测轮数 |")
	fmt.Println("| ---: | ---: | ---: |")
	for i, n := range counts {
		fmt.Printf("| %d | %d | %d |\n", i, n, (i+1)/2)
	}
	fmt.Printf("\n从原单读取清点数量，从对应交接单读取移交总数。两数不同就要求复测，数量相同就通过，最多两轮。从独立会话验证原值不变并直接登记通过。两组都由固定规则驱动。该结果只验证事实与记录的一致性，无法推断人的意愿或模型的表现。\n\n按原单和轮次生成的事实序列 SHA-256 为 `%x`。\n", sha256.Sum256(b))
}
