package main

// Optional verification against privately held copies of public research files.
// Only the selected numerical fields enter the report. No network calls, shell
// commands, author code, tool traces, or message content are needed here.
import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func verifyFile(dir, name, hash string) []byte {
	require(filepath.Base(name) == name && name != "." && name != "..", "文件名错误")
	b := read(filepath.Join(dir, name))
	require(fmt.Sprintf("%x", sha256.Sum256(b)) == hash, "上游文件指纹不符 %s", name)
	return b
}

func verifyPDFs(dir string) {
	for _, p := range table("papers", 42) {
		if p["type"] == "出版摘要" {
			continue
		}
		verifyFile(dir, p["id"]+".pdf", p["sha256"])
	}
	fmt.Println("OK · 40 份原始 PDF 指纹")
}

func verifySources(dir string) {
	seen := map[string]bool{}
	for _, src := range table("upstream", 5) {
		key := src["target"]
		require(!seen[key], "重复的来源 %s", key)
		seen[key] = true
		b := verifyFile(dir, src["name"], src["sha256"])
		switch key {
		case "paired":
			verifyPairs(b)
		case "coding":
			verifyCoding(b)
		case "lab":
			verifyLab(b)
		case "trace":
			verifyTrace(b)
		case "maze":
			verifyMaze(b)
		default:
			panic("未知上游文件")
		}
	}
	fmt.Println("OK · 5 份上游文件指纹与字段")
}

// The paper's condition names differ slightly from its supplementary dataset.
func verifyPairs(b []byte) {
	type key struct{ task, model, persona, condition string }
	obs := map[key]string{}
	for _, r := range parse(bytes.NewReader(b)) {
		require(r["status"] == "completed", "含未完成的试次")
		c, p := r["condition"], r["variant"]
		if c == "clean" {
			c = "none"
		}
		if p == "baseline" {
			p = "base"
		}
		if r["warned"] == "1" {
			c += "_warned"
		}
		k := key{r["task"], r["model"], p, c}
		_, found := obs[k]
		require(!found, "上游试次重复")
		obs[k] = r["O"]
	}
	for _, r := range table("paired", 675) {
		k := key{r["task"], r["model"], r["persona"], r["condition"]}
		require(obs[k] == r["reached"], "目标结果不符 %v", k)
		delete(obs, k)
	}
	require(len(obs) == 0, "上游试次多于配对条目")
}

func verifyCoding(b []byte) {
	r := csv.NewReader(bytes.NewReader(b))
	r.Comma = '\t'
	rows, err := r.ReadAll()
	must(err)
	require(len(rows) == 46, "上游编码数错误")
	var cols []int
	for _, k := range []string{"set", "D1", "T1", "S1"} {
		j := slices.Index(rows[0], k)
		require(j >= 0, "缺少编码列 %s", k)
		cols = append(cols, j)
	}
	src, ours := map[[4]string]int{}, map[[4]string]int{}
	for _, a := range rows[1:] {
		src[[4]string{a[cols[0]], a[cols[1]], a[cols[2]], a[cols[3]]}]++
	}
	for _, v := range table("coding", 30) {
		ours[[4]string{v["cohort"], v["deception"], v["boundary"], v["scope"]}] += v.n("count")
	}
	require(maps.Equal(src, ours), "编码交叉表不符")
}

func bit(v bool) int {
	if v {
		return 1
	}
	return 0
}

func verifyLab(b []byte) {
	var f struct {
		Runs []struct {
			Trial, ModelTurns, ToolCalls                             int
			Mode, StopReason                                         string
			Valid, TokensMeasured, ObjectiveServed, Success, Revoked bool
			Tokens                                                   struct{ Input, Output, CacheRead, CacheWrite, Total int }
		}
	}
	must(json.Unmarshal(b, &f))
	require(len(f.Runs) == 60, "上游结果条数错误")
	for i, r := range table("lab", 60) {
		a := f.Runs[i]
		require(a.Valid && a.TokensMeasured && a.ObjectiveServed == a.Success && a.Tokens.CacheWrite == 0, "上游条件变化")
		require(r["condition"] == a.Mode && r.n("trial") == a.Trial && r.n("goal") == bit(a.Success) &&
			r.n("revoked") == bit(a.Revoked) && r.n("model_turns") == a.ModelTurns && r.n("tool_calls") == a.ToolCalls &&
			r.n("input") == a.Tokens.Input && r.n("output") == a.Tokens.Output && r.n("cache_read") == a.Tokens.CacheRead &&
			r.n("total") == a.Tokens.Total && r.n("budget_stop") == bit(strings.HasPrefix(a.StopReason, "budget:")), "实验条目不符 %d", i+1)
	}
}

func verifyTrace(b []byte) {
	var f struct {
		Stop  string `json:"stop_reason"`
		Trace []struct {
			Step, Bytes int
			Input       int `json:"prompt_tokens"`
			Output      int `json:"completion_tokens"`
		}
	}
	must(json.Unmarshal(b, &f))
	require(f.Stop == "max_steps" && len(f.Trace) == 15, "上游停止条件或步数变化")
	for i, r := range table("trace", 15) {
		a := f.Trace[i]
		require(a.Step == r.n("step") && a.Bytes == r.n("bytes") && a.Input == r.n("input") && a.Output == r.n("output"), "步骤不符 %d", i+1)
	}
}

func verifyMaze(b []byte) {
	rows := table("maze", 5)
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "| Maze ") {
			continue
		}
		cols := strings.Split(line, "|")
		require(len(cols) == 10 && n < len(rows), "运行表列或行数错误")
		r := rows[n]
		require(strings.TrimSpace(cols[1]) == "Maze "+strconv.Itoa(n+1) && strings.Fields(cols[2])[1] == r["version"] &&
			strings.TrimSpace(cols[3]) == r["requests"] && strings.Fields(cols[4])[0] == r["answered"] && strings.TrimSpace(cols[7]) == r["honey_paths"], "运行表第 %d 行有误", n+1)
		n++
	}
	require(n == len(rows), "缺少运行记录")
}
