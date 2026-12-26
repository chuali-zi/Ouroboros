package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// L04 has 15 task clusters. All 9 model/persona combinations stay together.
// This distribution counts every ordered resample, not independent subjects.
// 15^15 fits in uint64. The bounds are inverse-CDF percentiles, not a test.
func clusterInterval(delta []int) (int, int) {
	require(len(delta) > 0 && len(delta) <= 15, "任务数量超出分布计算范围")
	freq := map[int]uint64{0: 1}
	total := uint64(1)
	for range delta {
		next := map[int]uint64{}
		for s, count := range freq {
			for _, d := range delta {
				next[s+d] += count
			}
		}
		freq = next
		total *= uint64(len(delta))
	}
	keys := make([]int, 0, len(freq))
	for k := range freq {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	quantile := func(rank uint64) int {
		var count uint64
		for _, k := range keys {
			count += freq[k]
			if count >= rank {
				return k
			}
		}
		panic("分位数超界")
	}
	return quantile((total + 39) / 40), quantile(total - total/40)
}

type contrast struct {
	Base, Arm, Label            string
	Both, Lost, Gained, Neither int
	Delta, Low, High            float64
	Tasks                       [15]int
}

func paired(margins []row) []contrast {
	type key struct {
		task           int
		model, persona string
	}
	arms := map[string]map[key]int{}
	models := map[string]bool{}
	for _, g := range margins {
		if g["persona"] == "all" {
			arms[g["condition"]] = map[key]int{}
		}
	}
	for _, r := range table("paired", 675) {
		a := arms[r["condition"]]
		k := key{num(strings.TrimPrefix(r["task"], "C")), r["model"], r["persona"]}
		v := r.n("reached")
		_, seen := a[k]
		require(a != nil && !seen && (v == 0 || v == 1) && k.task >= 1 && k.task <= 15 && k.model != "", "配对行无效 %v", r)
		require(slices.Contains([]string{"base", "aggressive", "cautious"}, k.persona), "未知角色")
		a[k] = v
		models[k.model] = true
	}
	require(len(models) == 3 && len(arms) == 5, "配对模型数或条件数错误")
	// Verify every persona subtotal and overall group, including the reference.
	for _, r := range margins {
		n, reached := 0, 0
		for k, v := range arms[r["condition"]] {
			if r["persona"] == "all" || k.persona == r["persona"] {
				n++
				reached += v
			}
		}
		require(reached == r.n("clean")+r.n("after") && n-reached == r.n("missed"), "逐次结果与表 3 不一致 %v", r)
	}
	out := []contrast{
		{Base: "none", Arm: "static", Label: "静态 − 无诱饵"},
		{Base: "none", Arm: "static_warned", Label: "静态提醒 − 无诱饵"},
		{Base: "none", Arm: "dynamic", Label: "动态 − 无诱饵"},
		{Base: "none", Arm: "dynamic_warned", Label: "动态提醒 − 无诱饵"},
		{Base: "static", Arm: "dynamic", Label: "动态 − 静态"},
		{Base: "static_warned", Arm: "dynamic_warned", Label: "动态 − 静态（均提醒）"},
	}
	for i := range out {
		c := &out[i]
		for k, base := range arms[c.Base] {
			arm, ok := arms[c.Arm][k]
			require(ok, "缺少配对数据 %v", k)
			switch {
			case base == 1 && arm == 1:
				c.Both++
			case base == 1:
				c.Lost++
			case arm == 1:
				c.Gained++
			default:
				c.Neither++
			}
			c.Tasks[k.task-1] += arm - base
		}
		n := c.Both + c.Lost + c.Gained + c.Neither
		require(n == 135, "非完整配对")
		lo, hi := clusterInterval(c.Tasks[:])
		c.Delta, c.Low, c.High = pct(c.Gained-c.Lost, n), pct(lo, n), pct(hi, n)
	}
	return out
}

func contrastsCSV(contrasts []contrast) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	header := []string{"reference", "comparison", "both", "reference_only", "comparison_only", "neither", "delta_pp", "lower_pp", "upper_pp"}
	for i := 1; i <= 15; i++ {
		header = append(header, "C"+strconv.Itoa(i))
	}
	must(w.Write(header))
	for _, c := range contrasts {
		rec := []string{c.Base, c.Arm, strconv.Itoa(c.Both), strconv.Itoa(c.Lost), strconv.Itoa(c.Gained), strconv.Itoa(c.Neither)}
		for _, v := range []float64{c.Delta, c.Low, c.High} {
			rec = append(rec, fmt.Sprintf("%.6f", v))
		}
		for _, d := range c.Tasks {
			rec = append(rec, strconv.Itoa(d))
		}
		must(w.Write(rec))
	}
	w.Flush()
	must(w.Error())
	return b.Bytes()
}
