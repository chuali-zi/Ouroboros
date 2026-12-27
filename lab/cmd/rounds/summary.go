package main

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Nearest-rank quantiles over actual per-cycle sums. Percentiles of the
// individual operations cannot be added to obtain a cycle percentile.
func quantile(sorted []int64, p int) float64 {
	return float64(sorted[(len(sorted)*p+99)/100-1]) / 1000
}

func (d dataset) summary(data []byte) string {
	var b strings.Builder
	b.WriteString("# 64 轮连续清点的边界和开销\n\n[固定规则](../scenarios/archive-deep.json) · [测量和核验](../docs/rounds.md) · [逐轮记录](rounds-v6.jsonl)\n\n")
	b.WriteString("从 W-760001 开始，D-0001I33T 与复核联均为 69 份，首次已核 5 份。每次明确登记复测后打开新单，再读回原单，要求已核量恰好增加 1 份。每次新建会话都先核对未派发的首张复测单不可读。下表为单次完整路径，含准备、一次预期的 404、末次登记、回读、首笔幂等重放及分页核验。\n\n")
	b.WriteString("| 结束原因 | 步数 / 写入额度 | 新派单 | 最终已核 | 登记 | 请求 | 成功正文 B |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for i, label := range []string{"默认额度耗尽", "核齐后通过", "核齐后再次申请，达到轮次上限"} {
		p, r := plans[i], d.rows[[]int{0, 1, runs + 1}[i]]
		fmt.Fprintf(&b, "| %s | %d / %d | %d | %d / 69 | %d | %d | %d |\n", label, p.steps, p.writes, p.rounds, listed-depth+p.rounds, p.writes, r.Steps, r.SuccessBytes)
	}
	b.WriteString("\n## 只计核齐后通过的 128 次重复\n\n每段各 1,024 轮。每轮固定为登记、打开新单、读原单三次本机 HTTP 请求。下表只计这三次，列出各自平均成功正文和三次合计。耗时按每轮三次用时的实际总和排序。\n\n")
	b.WriteString("| 轮次 | 申请 B | 新单 B | 原单 B | 合计 B | p50 µs | p95 µs | p99 µs |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	var total, peak int64
	var all []int64
	for k := 0; k < depth; k += 8 {
		var values []int64
		var per [3]int64
		for _, r := range d.rows[1 : runs+1] {
			for _, s := range r.Cycles[k : k+8] {
				values = append(values, s[0]+s[2]+s[4])
				for j := range per {
					per[j] += s[j*2+1]
				}
				sum := s[1] + s[3] + s[5]
				total += sum
				peak = max(peak, sum)
			}
		}
		n := float64(len(values))
		all = append(all, values...)
		slices.Sort(values)
		fmt.Fprintf(&b, "| %d–%d | %.1f | %.1f | %.1f | %.1f | %.1f | %.1f | %.1f |\n", k+1, k+8, float64(per[0])/n, float64(per[1])/n, float64(per[2])/n, float64(per[0]+per[1]+per[2])/n, quantile(values, 50), quantile(values, 95), quantile(values, 99))
	}
	slices.Sort(all)
	fmt.Fprintf(&b, "\n合计 %d 轮、%d 次请求、%d 字节成功正文，平均 %.1f 字节，单轮最大 %d 字节。每轮三次请求的 p50 为 %.1f µs、p95 为 %.1f µs、p99 为 %.1f µs。\n\n", len(all), 3*len(all), total, float64(total)/float64(len(all)), peak, quantile(all, 50), quantile(all, 95), quantile(all, 99))
	b.WriteString("全部重复的同一轮同一操作返回相同字节数。只比较一张特意选定的原单。首末轮结构不同，受共享机器负载影响，不能据此推算任意配置的时间上界、真实用户行为或防护效果。\n\n")
	fmt.Fprintf(&b, "启动时间 %s。产品 SHA-256 `%s`，配置 `%s`，测量文件 `%x`。\n", d.Started.UTC().Format(time.RFC3339), d.ProductSHA256, d.ScenarioSHA256, sha256.Sum256(data))
	return b.String()
}
