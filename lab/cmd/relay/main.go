// Command relay measures balance changes separately from previously
// unseen balances. The preview is a child CLI with a bounded text protocol.
// No product code or model runtime is loaded into the verifier.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

const limit = 1_000_000

type balance [4]int

var opening = balance{28, 16, 12, 8}
var capacity = balance{7, 5, 6, 4}
var checkpoints = []int{4, 32, 256, 4096, 65536, limit}

type rule int

const (
	single rule = iota
	largest
	mixed
)

var names = []string{"顺次各一只", "库存最多优先", "固定种子混合"}

type schedule struct {
	rule rule
	rng  *rand.Rand
}

func sampler(r rule) schedule {
	return schedule{r, rand.New(rand.NewSource(18))}
}

// Move from a nonempty station, never more than its batch size. The mixed
// sequence samples from all currently legal (station, amount) pairs.
func (q schedule) order(turn int, before balance) (int, int) {
	switch q.rule {
	case single:
		return (turn - 1) % 4, 1
	case largest:
		k := 0
		for i, n := range before {
			if n > before[k] {
				k = i
			}
		}
		return k, min(before[k], capacity[k])
	case mixed:
		total := 0
		for i, n := range before {
			total += min(n, capacity[i])
		}
		index := q.rng.Intn(total)
		for i, n := range before {
			size := min(n, capacity[i])
			if index < size {
				return i, index + 1
			}
			index -= size
		}
	}
	panic("unreachable move")
}

func writeOrders(dst io.Writer, policy rule, steps int) error {
	w := bufio.NewWriterSize(dst, 32768)
	q, s := sampler(policy), opening
	for turn := 1; turn <= steps; turn++ {
		k, amount := q.order(turn, s)
		if _, err := fmt.Fprintf(w, "%d %d %d\n", turn, k, amount); err != nil {
			return err
		}
		s[k] -= amount
		s[(k+1)%4] += amount
	}
	return w.Flush()
}

type receipt struct {
	Step, From, Units int
	After             []int
}
type output struct {
	Status, Phase        string
	Step, Limit, Returns int
	Stock                []int
	Receipt              *receipt
}
type point struct {
	Turn, Distinct, FirstRepeat, Earlier, LastNew, Home int
	Bytes                                               int64
}

// Reconstruct expected choices independently of the stdin producer. Each
// stock is checked component by component, including the unused stations.
func verify(src io.Reader, policy rule, steps int) ([]point, error) {
	scan := bufio.NewScanner(src)
	scan.Buffer(make([]byte, 4096), 4096)
	q, prev := sampler(policy), opening
	seen := map[balance]int{opening: 0}
	var p point
	var rows []point
	for turn := 1; turn <= steps; turn++ {
		if !scan.Scan() {
			return nil, fmt.Errorf("missing step %d", turn)
		}
		line := scan.Bytes()
		p.Bytes += int64(len(line) + 1)
		v := output{Returns: -1, Receipt: &receipt{From: -1}}
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, fmt.Errorf("step %d: %w", turn, err)
		}
		phase := "ready"
		if turn == steps {
			phase = "full"
		}
		if v.Status != "applied" || v.Step != turn || v.Limit != steps || v.Phase != phase || len(v.Stock) != 4 || v.Receipt == nil || len(v.Receipt.After) != 4 {
			return nil, fmt.Errorf("bad envelope at step %d", turn)
		}
		k, amount := q.order(turn, prev)
		r := v.Receipt
		if r.From != k || r.Step != turn || r.Units != amount || amount < 1 || amount > capacity[k] || amount > prev[k] {
			return nil, fmt.Errorf("wrong transfer at step %d", turn)
		}
		now := balance(v.Stock)
		total := 0
		for i, n := range now {
			delta := 0
			if i == k {
				delta = -amount
			}
			if i == (k+1)%4 {
				delta = amount
			}
			if n < 0 || n > 64 || r.After[i] != n || n != prev[i]+delta {
				return nil, fmt.Errorf("balance error at step %d", turn)
			}
			total += n
		}
		if total != 64 || prev == now {
			return nil, fmt.Errorf("unchanged or invalid total at step %d", turn)
		}
		if now == opening {
			p.Home++
		}
		if p.Home != v.Returns {
			return nil, fmt.Errorf("opening visits at step %d", turn)
		}
		if prevTurn, ok := seen[now]; !ok {
			seen[now] = turn
			p.LastNew = turn
		} else if p.FirstRepeat == 0 {
			p.FirstRepeat = turn
			p.Earlier = prevTurn
		}
		prev = now
		p.Turn, p.Distinct = turn, len(seen)
		for _, stop := range checkpoints {
			if stop == turn {
				rows = append(rows, p)
			}
		}
	}
	if scan.Scan() {
		return nil, errors.New("unexpected extra output")
	}
	if e := scan.Err(); e != nil {
		return nil, e
	}
	return rows, nil
}

func trial(ctx context.Context, bin string, r rule) ([]point, error) {
	cmd := exec.CommandContext(ctx, bin, "-limit", strconv.Itoa(limit))
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	written := make(chan error, 1)
	go func() {
		e := writeOrders(in, r, limit)
		written <- errors.Join(e, in.Close())
	}()
	points, err := verify(out, r, limit)
	if err != nil {
		_ = cmd.Process.Kill()
	}
	if e := errors.Join(err, <-written, cmd.Wait()); e != nil {
		return nil, e
	}
	return points, nil
}

func describe(p point) string {
	if p.FirstRepeat == 0 {
		return "—"
	}
	return fmt.Sprintf("%d → %d", p.FirstRepeat, p.Earlier)
}

func report(ctx context.Context, bin string, dst io.Writer) error {
	var b bytes.Buffer
	fmt.Fprint(&b, "# 四站周转 · 库存变化与重复\n\n")
	fmt.Fprint(&b, "每种规则从相同的 64 只箱子开始，向独立的本地预览程序输入 1,000,000 笔固定脚本移交。只取四个站点的库存作为状态，去除编号、计数、回执记录和预算。不同库存含初始状态。首次重复记为“当前步 → 先前步”，第 0 步是起始库存，回到起点仅计与初始库存相同的步。\n\n")
	fmt.Fprintln(&b, "| 选择规则 | 累计移交 | 不同库存 | 首次重复 | 最后出现新库存的步数 | 回到起点次数 | 累计输出字节 |")
	fmt.Fprintln(&b, "| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
	for i, label := range names {
		points, e := trial(ctx, bin, rule(i))
		if e != nil {
			return fmt.Errorf("%s: %w", label, e)
		}
		for _, p := range points {
			fmt.Fprintf(&b, "| %s | %d | %d | %s | %d | %d | %d |\n", label, p.Turn, p.Distinct, describe(p), p.LastNew, p.Home, p.Bytes)
		}
	}
	fmt.Fprint(&b, "\n每步核对合法数量、来源和去向、其余两站、合计 64、回执、累计回到起点次数和终止状态。输出按 JSON 行加一个换行字节计，含回执和当前库存，不含输入、界面、网络或实验端的记忆。表中各行是同一路径的累计检查点，不能相加。\n\n")
	fmt.Fprintln(&b, "该预览独立于 v0.6.0 服务。三条路径由程序确定，不能用作智能体自主继续、辨别或防守效果的证据。")
	_, e := dst.Write(b.Bytes())
	return e
}

func main() {
	bin := flag.String("binary", "", "trusted local relay executable")
	flag.Parse()
	if flag.NArg() != 0 || *bin == "" {
		flag.Usage()
		os.Exit(2)
	}
	path, e := filepath.Abs(*bin)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if e == nil {
		e = report(ctx, path, os.Stdout)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
