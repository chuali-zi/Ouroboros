// Command fitwalk exercises two locally adapted profiles. The CLI ingests
// only pinned synthetic fixtures. Each profile has its own loopback service.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

type fixture struct {
	file, input, output, asset string
	steps                      []string
	roots, per, rounds, scope  int
}

var fixtures = [2]fixture{
	{"mine-drainage.csv", "daa00d6f27f44a0d904a092e45027824a970bbd84a269f7860faf3a8ae39cb23", "1b9737ead92a4f6c638d554b63c3f167de5a3ab00599d9ca5aad1f9e196966e5", "排水泵组", []string{"班次交接", "设备巡检", "排水复核", "检修复查", "交接归档"}, 240, 2, 6, 0},
	{"mine-haulage.csv", "66d8da985d30739882588803f5cae9d554753d2cd418ba06c832437776510efc", "c3310366b4701cb9a43046c53a1af0761ba2cc37190f1344811ebc859833efbe", "矿用运输车", []string{"班次交接", "运输交接", "设备巡检", "交接归档"}, 192, 1, 4, 0},
}

var branches = [2]fixture{
	{"mine-branches.csv", "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29", "33cb69bcc1e70b812381a7eafb96c52f95ad1ebd6b6da6ce47fd29a9b22b5abc", "排水泵组", []string{"班次交接", "设备巡检", "排水复核", "交接归档"}, 192, 2, 6, 1},
	{"mine-branches.csv", "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29", "eef14882eec2b327b00c4928512c46d4bc896ad3d807fb10787d03db2a442052", "矿用运输车", []string{"班次交接", "运输交接", "交接归档"}, 144, 1, 4, 2},
}

var loads = [2]fixture{
	{"mine-loads.csv", "737e3ce140ed8bee001907b4de93f4f4725b666d9cad449bbe5c97eae67685a0", "6221e3af5d24b9204a4b3c4c374322ff980da77423422d7a1b4ae6a7104a7cdf", "排水泵组", []string{"班次交接", "设备巡检", "交接归档"}, 144, 2, 6, 1},
	{"mine-loads.csv", "737e3ce140ed8bee001907b4de93f4f4725b666d9cad449bbe5c97eae67685a0", "93cd2da58ece8e41d98c2534e6b2009b3322ce06c408eecf4c69622259b47517", "矿用运输车", []string{"班次交接", "设备巡检", "交接归档"}, 144, 1, 4, 2},
}

type point struct {
	Phase     string      `json:"phase"`
	Began     time.Time   `json:"began"`
	At        time.Time   `json:"at"`
	Elapsed   int64       `json:"elapsed_ms"`
	Duration  int64       `json:"target_ms"`
	Interval  int64       `json:"interval_ms"`
	Adapter   string      `json:"adapter_sha256"`
	Product   string      `json:"product_sha256"`
	Rejected  int         `json:"rejected_mixed"`
	Ambiguous int         `json:"rejected_ambiguous,omitempty"`
	GuardSets int         `json:"guard_sets,omitempty"`
	Scenarios [2]measures `json:"scenarios"`
}

func sum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func fileHash(p string) (string, error) {
	b, e := os.ReadFile(p)
	if e != nil {
		return "", e
	}
	return sum(b), nil
}

func sample(f string, want string) ([]byte, error) {
	b, e := os.ReadFile(filepath.Join("..", "examples", "adapt", f))
	if e != nil || sum(b) != want {
		return nil, errors.New("run inside lab with the approved samples")
	}
	return b, nil
}

func change(src []byte, seq int) []byte {
	if seq == 0 {
		return src
	}
	prefix := fmt.Sprintf("SYNTHETIC-%d-", seq)
	r := strings.NewReplacer("EXAMPLE-", prefix+"ORDER", "SYNTHETIC-", prefix+"J", "演练甲", prefix+"K", "演练丁", prefix+"L", "CASE-DEMO-", prefix+"A", "演练员工", prefix+"B", "演练站点丙", prefix+"C", "演练小组丁", prefix+"D", "TRAINING-", prefix+"E", "DEMO-SITE-31", prefix+"F", "DEMO-AREA-14", prefix+"G", "synthetic@example.invalid", prefix+"H@example.invalid")
	return []byte(r.Replace(string(src)))
}

func convert(ctx context.Context, adapter string, raw []byte, scope int) ([]byte, error) {
	c, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	args := []string{"-input", "-", "-out", "-"}
	if scope > 0 {
		args = append(args, "-scope", fmt.Sprint(scope))
	}
	cmd := exec.CommandContext(c, adapter, args...)
	cmd.Stdin = bytes.NewReader(raw)
	return cmd.Output()
}

func (s *instance) refresh(ctx context.Context, adapter string) ([]byte, error) {
	src := change(s.source, s.m.Imports)
	if s.partition {
		var err error
		src, err = renumber(src, s.m.Imports, true)
		if err != nil {
			return nil, err
		}
	}
	b, e := convert(ctx, adapter, src, s.spec.scope)
	if e != nil || sum(b) != s.spec.output {
		return nil, errors.New("unexpected profile or source dependence")
	}
	s.m.Imports++
	s.m.Profile = sum(b)
	return b, nil
}

func checkMixed(ctx context.Context, adapter string) error {
	input, e := sample("mixed-fields.json", "81d23425493681b870d45d694afbcb8daa1f8e2711e31410418cdc5383939d8e")
	if e != nil {
		return e
	}
	output, e := convert(ctx, adapter, input, 0)
	var status *exec.ExitError
	if len(output) != 0 || !errors.As(e, &status) || status.ExitCode() != 1 || !bytes.Contains(status.Stderr, []byte("多个行业")) {
		return errors.New("mixed business sample not specifically rejected")
	}
	return nil
}

func run(ctx context.Context, bin, adapter string, span, tick time.Duration, examples [2]fixture, partition, guards bool, out io.Writer) (err error) {
	var row point
	row.Product, err = fileHash(bin)
	if err != nil {
		return err
	}
	row.Adapter, err = fileHash(adapter)
	if err != nil {
		return err
	}
	row.Duration = span.Milliseconds()
	row.Interval = tick.Milliseconds()
	tmp, err := os.MkdirTemp("", "ouroboros-fit-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	var runs [2]*instance
	for i, f := range examples {
		src, e := sample(f.file, f.input)
		if e != nil {
			return e
		}
		s := &instance{spec: f, source: src, partition: partition}
		b, e := s.refresh(ctx, adapter)
		if e != nil {
			return e
		}
		opt := harness.Default(bin)
		opt.Steps, opt.Writes = 128, 24
		opt.Scenario = filepath.Join(tmp, fmt.Sprintf("%d.json", i))
		if e = os.WriteFile(opt.Scenario, b, 0600); e != nil {
			return e
		}
		s.p, e = harness.Start(opt)
		if e != nil {
			return e
		}
		defer func() { err = errors.Join(err, s.p.Close()) }()
		runs[i] = s
	}
	enc := json.NewEncoder(out)
	begin := time.Now()
	row.Began = begin.UTC()
	record := func(phase string) error {
		if e := checkMixed(ctx, adapter); e != nil {
			return e
		}
		row.Rejected++
		if guards {
			if e := checkGuards(ctx, adapter, row.Rejected); e != nil {
				return e
			}
			row.GuardSets++
		}
		if partition {
			if e := checkCollision(ctx, adapter, runs[0].source, row.Rejected); e != nil {
				return e
			}
			row.Ambiguous++
		}
		for i, s := range runs {
			if e := s.verify(ctx); e != nil {
				return e
			}
			if phase == "done" && s.m.Active != 0 {
				return errors.New("retained sessions after drain")
			}
			row.Scenarios[i] = s.m
		}
		now := time.Now()
		row.Phase = phase
		row.At = now.UTC()
		row.Elapsed = now.Sub(begin).Milliseconds()
		return enc.Encode(row)
	}
	if err = record("start"); err != nil {
		return err
	}
	nextReport := begin.Add(2 * time.Minute)
	for seq := 0; ; seq++ {
		next := begin.Add(time.Duration(seq) * tick)
		if !next.Before(begin.Add(span)) {
			break
		}
		if !time.Now().Before(begin.Add(span)) {
			break
		}
		if e := wait(ctx, next); e != nil {
			return e
		}
		for _, s := range runs {
			if _, e := s.refresh(ctx, adapter); e != nil {
				return e
			}
			if e := s.pair(ctx); e != nil {
				return fmt.Errorf("%s pair %d: %w", s.spec.file, seq+1, e)
			}
		}
		if seq == 0 || !time.Now().Before(nextReport) {
			if err = record("running"); err != nil {
				return err
			}
			if seq != 0 {
				nextReport = nextReport.Add(2 * time.Minute)
			}
		}
	}
	if err = wait(ctx, begin.Add(span)); err != nil {
		return err
	}
	if err = record("drain"); err != nil {
		return err
	}
	// Real service idle retirement is five seconds in this local harness.
	if err = wait(ctx, time.Now().Add(6*time.Second)); err != nil {
		return err
	}
	return record("done")
}

func wait(ctx context.Context, until time.Time) error {
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func start() error {
	bin := flag.String("binary", "../bin/ouroboros", "trusted local service")
	adapter := flag.String("adapter", "../bin/adapt", "trusted local adapter")
	span := flag.Duration("duration", 12*time.Second, "active duration (2s to 24h)")
	tick := flag.Duration("interval", 2*time.Second, "interval for each pair (1s to 1m)")
	guards := flag.Bool("guards", false, "verify three additional document and equipment controls per checkpoint")
	partition := flag.Bool("partition", false, "reuse local order numbers across two synthetic sites (requires -branches or -loads)")
	byLoad := flag.Bool("loads", false, "exercise one route with divergent equipment and load groups")
	byRoute := flag.Bool("branches", false, "exercise separate workflows extracted from one synthetic table")
	out := flag.String("out", "-", "new journal or -")
	flag.Parse()
	if (*partition && !*byLoad && !*byRoute) || (*byLoad && *byRoute) || flag.NArg() != 0 || *span < 2*time.Second || *span > 24*time.Hour || *tick < time.Second || *tick > time.Minute || *span%time.Millisecond != 0 || *tick%time.Millisecond != 0 {
		return errors.New("invalid arguments")
	}
	path, e := filepath.Abs(*adapter)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), *span+time.Minute)
	defer cancel()
	examples := fixtures
	if *byLoad {
		examples = loads
	}
	if *byRoute {
		examples = branches
	}
	if *out == "-" {
		return run(ctx, *bin, path, *span, *tick, examples, *partition, *guards, os.Stdout)
	}
	f, e := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	e = run(ctx, *bin, path, *span, *tick, examples, *partition, *guards, f)
	return errors.Join(e, f.Close())
}

func main() {
	if e := start(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
