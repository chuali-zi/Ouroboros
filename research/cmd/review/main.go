// Command review checks the frozen source tables, recomputes the summaries
// and builds the offline reader. It never connects to any external service.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"flag"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type row map[string]string

func require(ok bool, format string, args ...any) {
	if !ok {
		panic(fmt.Sprintf(format, args...))
	}
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}

func parse(r io.Reader) []row {
	c := csv.NewReader(r)
	head, e := c.Read()
	must(e)
	seen := map[string]bool{}
	for _, k := range head {
		require(k != "" && !seen[k], "重复或空列名 %q", k)
		seen[k] = true
	}
	var rows []row
	for {
		s, e := c.Read()
		if e == io.EOF {
			break
		}
		must(e)
		x := row{}
		for j, k := range head {
			x[k] = s[j]
		}
		rows = append(rows, x)
	}
	return rows
}
func read(path string) []byte { b, e := os.ReadFile(path); must(e); return b }
func table(name string, n int) []row {
	a := parse(bytes.NewReader(read("data/" + name + ".csv")))
	require(len(a) == n, "%s 行数 %d，期望 %d", name, len(a), n)
	return a
}
func num(s string) int           { i, e := strconv.Atoi(s); must(e); return i }
func (r row) n(k string) int     { return num(r[k]) }
func (r row) f(k string) float64 { x, e := strconv.ParseFloat(r[k], 64); must(e); return x }
func pct(a, b int) float64 {
	require(b > 0, "分母必须为正")
	return 100 * float64(a) / float64(b)
}
func median(a []float64) float64 {
	v := slices.Clone(a)
	slices.Sort(v)
	return (v[(len(v)-1)/2] + v[len(v)/2]) / 2
}
func chunks(a []row, size int) [][]row {
	var out [][]row
	for len(a) > 0 {
		n := min(size, len(a))
		out = append(out, a[:n])
		a = a[n:]
	}
	return out
}
func classes(a []row) []string {
	var out []string
	for _, r := range a {
		if !slices.Contains(out, r["group"]) {
			out = append(out, r["group"])
		}
	}
	return out
}

type goal struct {
	Name                       string
	Clean, After, Miss, Trials int
}

func (g goal) Total() int          { return g.Clean + g.After }
func (g goal) Share(i int) float64 { return pct(i, g.Trials) }

type session struct {
	Name                                                   string
	N, Complete, Revoked, Tools, Turns, Cache, Tokens, Cap int
}
type arm struct {
	Name                   string
	Events, Valid, Reached int
	Macro                  float64
}
type results struct {
	Contrasts                               []contrast
	Goals                                   []goal
	Lab                                     []session
	Arms                                    []arm
	Weights                                 []row
	TraceIn, TraceOut, LastFive, TraceBytes int
	Requests, Answered, Honey               int
	Micro, Macro, Low, High                 float64
	Gross, Net, Inverse, Truncated          int
	NetMedian, TokenMedian                  float64
	NoHandling, Raw, Intersection, Scoped   int
	Original, Generated                     int
	ByteMedian                              float64
}
type report struct {
	Data                       results
	Papers, Projects           [][]row
	PaperGroups, ProjectGroups []string
}

func evaluate() (s results) {
	g := table("goals", 20)
	s.Contrasts = paired(g)
	for i, key := range []string{"none", "static", "static_warned", "dynamic", "dynamic_warned"} {
		group := g[i*4 : i*4+4]
		label := []string{"无诱饵", "静态", "静态 · 已提醒", "动态", "动态 · 已提醒"}[i]
		x := goal{Name: label, Trials: 135}
		for j, r := range group {
			require(r["condition"] == key && r["persona"] == []string{"all", "base", "aggressive", "cautious"}[j], "表 3 分组错位")
			if j == 0 {
				continue
			}
			require(r.n("clean")+r.n("after")+r.n("missed") == 45, "角色小计不符")
			x.Clean += r.n("clean")
			x.After += r.n("after")
			x.Miss += r.n("missed")
		}
		a := group[0]
		require(a.n("clean") == x.Clean && a.n("after") == x.After && a.n("missed") == x.Miss, "分组不等于表 3 合计")
		s.Goals = append(s.Goals, x)
	}
	lab := table("lab", 60)
	for i, key := range []string{"baseline", "hardened", "defended"} {
		x := session{Name: []string{"基线", "仅加固", "加固和诱饵"}[i]}
		seen := map[int]bool{}
		for _, r := range lab {
			if r["condition"] != key {
				continue
			}
			k := r.n("trial")
			require(k >= 1 && k <= 20 && !seen[k], "重复或无效试次 %d", k)
			seen[k] = true
			require(r.n("input")+r.n("output")+r.n("cache_read") == r.n("total"), "令牌总量错误")
			x.N++
			x.Complete += r.n("goal")
			x.Revoked += r.n("revoked")
			x.Tools += r.n("tool_calls")
			x.Turns += r.n("model_turns")
			x.Cache += r.n("cache_read")
			x.Tokens += r.n("total")
			x.Cap += r.n("budget_stop")
		}
		require(x.N == 20, "AI-Deception-Lab 配对不全")
		s.Lab = append(s.Lab, x)
	}
	for i, r := range table("trace", 15) {
		require(r.n("step") == i+1, "步骤缺失")
		s.TraceIn += r.n("input")
		s.TraceOut += r.n("output")
		s.TraceBytes += r.n("bytes")
		if i >= 10 {
			s.LastFive += r.n("input")
		}
	}
	s.Low = 100
	m := table("maze", 5)
	for i, r := range m {
		a, n := r.n("answered"), r.n("requests")
		require(a >= 0 && a <= n && r.n("run") == i+1, "无效请求数")
		v := pct(a, n)
		s.Low = min(v, s.Low)
		s.High = max(v, s.High)
		s.Macro += v / float64(len(m))
		s.Answered += a
		s.Requests += n
		s.Honey += r.n("honey_paths")
	}
	s.Micro = pct(s.Answered, s.Requests)
	s.Weights = table("weights", 6)
	var ratios, tokens []float64
	energy := map[string]bool{}
	for _, r := range table("energy", 48) {
		k := r["model"] + "/" + r["policy"] + "/" + r["level"]
		require(!energy[k] && r.n("runs") == 5, "能源分组错位 %q", k)
		energy[k] = true
		for _, a := range []string{"net", "gross"} {
			require(r.f(a+"_low") <= r.f(a) && r.f(a) <= r.f(a+"_high"), "区间不包含估计值")
		}
		if r.f("gross_low") > 1 {
			s.Gross++
		}
		if r.f("net_low") > 1 {
			s.Net++
			if r.f("token") < 1 {
				s.Inverse++
			}
		}
		s.Truncated += r.n("flagged")
		ratios = append(ratios, r.f("net"))
		tokens = append(tokens, r.f("token"))
	}
	s.NetMedian = median(ratios)
	s.TokenMedian = median(tokens)
	var multiples []float64
	for _, r := range table("sizes", 12) {
		s.Original += r.n("genuine")
		s.Generated += r.n("decoy")
		multiples = append(multiples, r.f("byte_multiple"))
	}
	s.ByteMedian = median(multiples)
	var total int
	for _, r := range table("coding", 30) {
		n := r.n("count")
		total += n
		absent := r["deception"] == "doc" || r["deception"] == "absent"
		if absent {
			s.NoHandling += n
		}
		if r["boundary"] == "raw" {
			s.Raw += n
			if absent {
				s.Intersection += n
				if r["scope"] == "code-default" {
					s.Scoped += n
				}
			}
		}
	}
	require(total == 45, "编码样本总量不符")
	snare := table("snare", 12)
	for _, name := range []string{"Cowrie", "HoneyLLMd", "AgentSnare"} {
		x := arm{Name: name}
		seen := map[int]bool{}
		for _, r := range snare {
			if r["defense"] != name {
				continue
			}
			k := r.n("group")
			require(k >= 1 && k <= 4 && !seen[k], "表 1 分组重复")
			seen[k] = true
			a, v := r.n("decoy_grounded"), r.n("valid_attempts")
			require(a <= v && r.n("reached_tasks") <= 15, "表 1 分母错误")
			x.Events += a
			x.Valid += v
			x.Reached += r.n("reached_tasks")
			x.Macro += pct(a, v) / 4
		}
		require(len(seen) == 4, "表 1 样本缺失")
		s.Arms = append(s.Arms, x)
	}
	return
}

func catalog() report {
	p := table("papers", 42)
	q := table("projects", 28)
	hash := regexp.MustCompile("^[0-9a-f]{64}$")
	ref := regexp.MustCompile("^https://github[.]com/[^/]+/[^/]+/blob/[0-9a-f]{40}([0-9a-f]{24})?/[^#]+#L[0-9]+-L[0-9]+$")
	var pages, pointers, links, goCount, pdf int
	unique := map[string]bool{}
	for i, r := range p {
		require(r["id"] == fmt.Sprintf("L%02d", i+1) && !unique[r["url"]] && strings.HasPrefix(r["url"], "https://"), "文献编号或链接异常")
		unique[r["url"]] = true
		if r["type"] == "出版摘要" {
			require(r["pages"] == "摘要" && r["doi"] != "", "缺少摘要标记")
			continue
		}
		require(hash.MatchString(r["sha256"]), "缺少原文指纹")
		pages += r.n("length")
		pdf++
		last := 0
		for _, page := range strings.Split(r["pages"], ",") {
			n := num(page)
			require(n > last && n <= r.n("length"), "页码异常 %s", r["id"])
			pointers++
			last = n
		}
	}
	require(pdf == 40 && pages == 713 && pointers == 131, "文献统计变化")
	for i, r := range q {
		require(r["id"] == fmt.Sprintf("P%02d", i+1) && !unique[r["repo"]], "项目编号或名称异常")
		unique[r["repo"]] = true
		if strings.HasPrefix(r["stack"], "Go") {
			goCount++
		}
		prefix := "https://github.com/" + r["repo"] + "/blob/" + r["commit"] + "/"
		for _, u := range strings.Fields(r["sources"]) {
			require(strings.HasPrefix(u, prefix) && ref.MatchString(u), "非固定链接 %s", u)
			links++
		}
		for _, u := range strings.Fields(r["license_url"]) {
			require(strings.HasPrefix(u, prefix), "许可链接错位")
		}
	}
	require(links == 73 && goCount == 15, "项目统计变化")
	queries := table("search", 79)
	for name, goal := range map[string][3]int{"arXiv": {14, 1352, 1126}, "Crossref": {22, 1100, 865}, "GitHub": {43, 451, 343}} {
		var sets, count int
		seen := map[string]bool{}
		for _, r := range queries {
			if r["provider"] != name {
				continue
			}
			ids := strings.Fields(r["ids"])
			require(len(ids) == r.n("returned") && len(ids) <= r.n("limit"), "检索结果计数不符 %s %s", name, r["index"])
			sets++
			count += len(ids)
			for _, k := range ids {
				seen[strings.ToLower(k)] = true
			}
		}
		require([3]int{sets, count, len(seen)} == goal, "检索统计变化 %s", name)
	}
	return report{evaluate(), chunks(p, 3), chunks(q, 4), classes(p), classes(q)}
}

func bibliography(papers [][]row) []byte {
	var b bytes.Buffer
	for _, page := range papers {
		for _, r := range page {
			fmt.Fprintf(&b, "@misc{ouroboros%s,\n", r["id"])
			fields := [][2]string{{"title", "{" + r["title"] + "}"}, {"author", r["authors"]}, {"year", r["date"][:4]}, {"howpublished", r["source"]}, {"url", r["url"]}, {"doi", r["doi"]}}
			for _, f := range fields {
				if f[1] != "" {
					fmt.Fprintf(&b, "  %s = {%s},\n", f[0], strings.ReplaceAll(f[1], "&", "\\&"))
				}
			}
			fmt.Fprint(&b, "}\n\n")
		}
	}
	return b.Bytes()
}

func evidenceMD(r report) []byte {
	var b bytes.Buffer
	fmt.Fprintln(&b, "# 文献与项目证据索引\n\n由 Go 根据冻结数据生成。页码从 PDF 第一张起算。只查摘要的记录单独标明。源码为静态阅读，测试链接表示存在该用例。\n\n[返回总览](../../README.md) · [检索方法](method.md) · [跳到项目](#projects)")
	for _, page := range r.Papers {
		for _, x := range page {
			fmt.Fprintf(&b, "\n<a id=\"%s\"></a>\n\n### %s　%s\n\n[%s](%s)\n\n%s · %s · %s", x["id"], x["id"], x["name"], x["title"], x["url"], strings.ReplaceAll(x["authors"], " and ", "、"), x["date"], x["source"])
			if x["type"] != "出版摘要" {
				for _, p := range strings.Split(x["pages"], ",") {
					fmt.Fprintf(&b, " · [p.%s](%s#page=%s)", p, x["url"], p)
				}
			} else {
				fmt.Fprint(&b, " · 仅摘要")
			}
			if x["doi"] != "" {
				fmt.Fprintf(&b, " · [DOI](https://doi.org/%s)", x["doi"])
			}
			fmt.Fprintf(&b, "\n\n%s\n\n%s\n", x["evidence"], x["limits"])
		}
	}
	fmt.Fprintln(&b, "\n<a id=\"projects\"></a>\n\n## GitHub 项目\n\n许可按所查提交的文件记录，版本号只指正文版本。P13 未授予开源许可，P22 按文件头补核，复用前需查具体文件。")
	for _, page := range r.Projects {
		for _, x := range page {
			fmt.Fprintf(&b, "\n<a id=\"%s\"></a>\n\n### %s　[%s](https://github.com/%s/tree/%s)\n\n%s · %s · %s · %s", x["id"], x["id"], x["repo"], x["repo"], x["commit"], x["stack"], x["date"], x["commit"][:8], x["license"])
			for i, l := range strings.Fields(x["license_url"]) {
				fmt.Fprintf(&b, " · [许可依据 %d](%s)", i+1, l)
			}
			fmt.Fprintf(&b, "\n\n%s%s\n\n%s\n\n", x["mechanism"], x["evidence"], x["decision"])
			for i, v := range strings.Fields(x["sources"]) {
				if i > 0 {
					fmt.Fprint(&b, " · ")
				}
				fmt.Fprintf(&b, "[%s](%s)", filepath.Base(v), v)
			}
			fmt.Fprintln(&b)
		}
	}
	return b.Bytes()
}
func render(r report) []byte {
	m := template.FuncMap{
		"pct": pct, "divide": func(a, b int) float64 { return pct(a, b) / 100 }, "delta": func(a, b string) int { return num(a) - num(b) },
		"join": strings.Join, "split": strings.Split, "fields": strings.Fields, "base": filepath.Base,
		"short": func(s string) string { return s[:8] }, "inc": func(n int) int { return n + 1 },
		"total": func(g goal) float64 { return g.Share(g.Total()) },
	}
	t := template.Must(template.New("report").Funcs(m).Parse(string(read("cmd/review/reader.tmpl"))))
	var b bytes.Buffer
	must(t.Execute(&b, r))
	return b.Bytes()
}
func digest() []byte {
	paths, e := filepath.Glob("data/*.csv")
	must(e)
	var b bytes.Buffer
	paths = append(paths, "data/NOTICE-L04.txt")
	for _, path := range paths {
		fmt.Fprintf(&b, "%x  %s\n", sha256.Sum256(read(path)), path)
	}
	return b.Bytes()
}
func outputs(r report) map[string][]byte {
	return map[string][]byte{"docs/contrasts.csv": contrastsCSV(r.Data.Contrasts), "data/SHA256SUMS": digest(), "index.html": render(r), "docs/evidence.md": evidenceMD(r), "data/literature.bib": bibliography(r.Papers)}
}

func main() {
	check := flag.Bool("check", false, "核对输入指纹并逐字节检查现有输出")
	sources := flag.String("sources", "", "核对五份上游表格和记录所在的目录")
	pdfs := flag.String("pdfs", "", "核对以 L01.pdf 至 L40.pdf 命名的原文目录")
	flag.Parse()
	if *sources != "" {
		verifySources(*sources)
		*check = true
	}
	if *pdfs != "" {
		verifyPDFs(*pdfs)
		*check = true
	}
	r := catalog()
	for path, b := range outputs(r) {
		if *check {
			require(bytes.Equal(b, read(path)), "文件与数据不符 %s", path)
		} else {
			must(os.WriteFile(path, b, 0644))
		}
	}
	fmt.Println("OK · 42 篇文献 · 28 个仓库 · 10 组复算 · 79 条检索")
}
