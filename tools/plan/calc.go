package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

type options struct {
	limits            engine.Limits
	rounds, roots     int
	file, out, format string
}
type row struct {
	Per, Finished, Qualified, Changed int
	Rounds, Writes, Steps, Bytes      int
	MaxSteps, MaxBytes, TotalSteps    int
	TotalBytes                        int64
}
type report struct {
	options
	source                 string
	count, original, limit int
	rows                   []row
	selected               *row
	profile                []byte
}

func (o options) validate() error {
	switch {
	case o.limits.Validate() != nil || o.limits.Writes < 1:
		return errors.New("use valid session limits with 1 <= writes <= steps")
	case o.rounds < 0 || o.rounds > 64 || o.roots < 0 || o.roots > scene.MaxBatches*scene.Lanes || (o.roots == 0) != (o.rounds == 0):
		return errors.New("set both -min-rounds (1..64) and -min-roots (1..1024), or omit both")
	case o.out != "" && o.roots == 0:
		return errors.New("output requires explicit -min-rounds and -min-roots")
	case o.format != "md" && o.format != "csv":
		return errors.New("format must be md or csv")
	}
	return nil
}

// The source has already passed scene.Compile (closed schema and unique
// fields). Read actual JSON value boundaries so changes do not rewrite titles,
// key ordering, whitespace, escaped keys or other numeric settings.
func field(b []byte, name string) (int, int, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return 0, 0, errInvariant
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return 0, 0, errInvariant
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return 0, 0, errInvariant
		}
		if key == name {
			end := int(d.InputOffset())
			return end - len(raw), end, nil
		}
	}
	return 0, 0, errInvariant
}
func candidate(raw []byte, per int) ([]byte, error) {
	a, b, e := field(raw, "inventory")
	if e != nil {
		return nil, e
	}
	i, j, e := field(raw[a:b], "per_check")
	if e != nil {
		return nil, e
	}
	var out bytes.Buffer
	out.Write(raw[:a+i])
	out.WriteString(strconv.Itoa(per))
	out.Write(raw[a+j:])
	if out.Len() <= scene.MaxConfigBytes {
		return out.Bytes(), nil
	}
	// An extra decimal digit can make a full-size scene exceed the file
	// limit. Remove insignificant whitespace only in this case.
	var smaller bytes.Buffer
	e = json.Compact(&smaller, out.Bytes())
	return smaller.Bytes(), e
}

// Minimize fixed-route requests, then successful response bytes. Prefer
// leaving the input intact in a tie, then use the smaller per-check value.
func (r report) prefer(v row) bool {
	old := r.selected
	switch {
	case r.roots == 0 || v.Finished != r.count || v.Qualified < r.roots:
		return false
	case old == nil:
		return true
	case v.TotalSteps != old.TotalSteps:
		return v.TotalSteps < old.TotalSteps
	case v.TotalBytes != old.TotalBytes:
		return v.TotalBytes < old.TotalBytes
	case old.Per == r.original || v.Per == r.original:
		return v.Per == r.original
	default:
		return v.Per < old.Per
	}
}

// A sweep visits each original ticket once per candidate. Browser calls
// advance in small batches, so cancellation needs no thread or network.
// The command line can evaluate a whole candidate in one call.
type sweep struct {
	report
	sourceWorld, world *scene.World
	input, body        []byte
	perMax, cursor     int
	partial            row
}

func prepare(o options, raw []byte) (*sweep, error) {
	if err := o.validate(); err != nil {
		return nil, err
	}
	source, err := scene.Compile(raw)
	if err != nil {
		return nil, err
	}
	var profile scene.Profile
	if json.Unmarshal(raw, &profile) != nil || profile.Inventory == nil {
		return nil, errors.New("scenario requires inventory rules")
	}
	r := report{options: o, source: source.ID(), count: source.Count() * scene.Lanes, original: profile.Inventory.PerCheck, limit: source.Rounds()}
	return &sweep{report: r, sourceWorld: source, input: raw, perMax: profile.Inventory.MaxPending}, nil
}

func (s *sweep) advance(n int) (bool, error) {
	if n <= 0 || len(s.rows) >= s.perMax {
		return false, errInvariant
	}
	if s.cursor == 0 {
		per := len(s.rows) + 1
		s.world, s.body = s.sourceWorld, s.input
		if per != s.original {
			var err error
			s.body, err = candidate(s.input, per)
			if err != nil {
				return false, err
			}
			s.world, err = scene.Compile(s.body)
			if err != nil {
				return false, err
			}
		}
		s.partial = row{Per: per}
	}
	end := s.cursor + min(s.count-s.cursor, n)
	if err := s.partial.measure(s.world, s.limits, s.rounds, s.cursor, end); err != nil {
		return false, err
	}
	s.cursor = end
	if s.cursor == s.count {
		v := s.partial
		s.rows = append(s.rows, v)
		if s.prefer(v) {
			s.selected = &v
			s.profile = s.body
		}
		s.cursor = 0
	}
	return len(s.rows) == s.perMax, nil
}

func (r report) markdown(w io.Writer) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# 场景预算试算\n\n输入指纹 `%s`，%d 张原单。当前每轮最多补 %d 份，每张原单最多复测 %d 轮。每个独立会话上限 %d 步、%d 笔登记、%d 字节成功正文。\n\n", r.source, r.count, r.original, r.limit, r.limits.Steps, r.limits.Writes, r.limits.Bytes)
	if r.roots > 0 {
		fmt.Fprintf(&b, "要求全部原单都能核齐并读回，其中至少 %d 张有 %d 轮或以上的清点增量。", r.roots, r.rounds)
		if r.selected != nil {
			wld, err := scene.Compile(r.profile)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "满足条件且总请求最少的方案为每轮最多补 **%d 份**，配置指纹 `%s`。总请求相同则优先正文更少、保留原设置、补核量更小的方案。\n\n", r.selected.Per, wld.ID())
		} else {
			b.WriteString("没有同时满足要求的方案。\n\n")
		}
	} else {
		b.WriteString("未指定最低轮数和原单数量，仅列出全部候选，不选择或写入配置。达标数与核齐读回数相同。\n\n")
	}
	b.WriteString("| 每轮最多补 | 核齐读回 | 达标 | 有进展轮数 | 轮次限 | 登记限 | 步数限 | 字节限 | 峰值步数 | 峰值字节 | 总请求 | 总正文字节 |\n| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
	for _, x := range r.rows {
		fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n", x.Per, x.Finished, x.Qualified, x.Changed, x.Rounds, x.Writes, x.Steps, x.Bytes, x.MaxSteps, x.MaxBytes, x.TotalSteps, x.TotalBytes)
	}
	b.WriteString("\n按单独立试走，查看清单、工单与交接依据，未齐复测、核齐即通过，最后回看原单。达标数和有进展轮数只统计核齐读回的原单。读回失败按步数或字节上限计。成本包含所有试走的实际请求步数和成功 JSON 正文，不含网络开销、排队、重试或时间成本。\n")
	_, err := w.Write(b.Bytes())
	return err
}

func (r report) csv(w io.Writer) error {
	out := csv.NewWriter(w)
	if e := out.Write([]string{"input_id", "roots", "per_check", "original", "min_rounds", "min_roots", "round_limit", "write_limit", "step_limit", "byte_limit", "finished", "qualified", "changing_rounds", "round_stops", "write_stops", "step_stops", "byte_stops", "max_steps", "max_body_bytes", "total_steps", "total_body_bytes", "selected"}); e != nil {
		return e
	}
	for _, x := range r.rows {
		line := []string{r.source}
		for _, n := range []int{r.count, x.Per, r.original, r.rounds, r.roots, r.limit, r.limits.Writes, r.limits.Steps, r.limits.Bytes, x.Finished, x.Qualified, x.Changed, x.Rounds, x.Writes, x.Steps, x.Bytes, x.MaxSteps, x.MaxBytes, x.TotalSteps} {
			line = append(line, strconv.Itoa(n))
		}
		line = append(line, strconv.FormatInt(x.TotalBytes, 10), strconv.FormatBool(r.selected != nil && x.Per == r.selected.Per))
		if e := out.Write(line); e != nil {
			return e
		}
	}
	out.Flush()
	return out.Error()
}
