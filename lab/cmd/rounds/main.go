package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const design = "rounds-v1"

type meta struct {
	Design, ProductSHA256, ScenarioSHA256 string
	Started                               time.Time
}

type dataset struct {
	meta
	rows []path
}

func collect(ctx context.Context, binary string) (dataset, error) {
	hash, e := offline.Hash(binary)
	if e != nil {
		return dataset{}, e
	}
	d := dataset{meta: meta{design, hash, scenarioHash, time.Now().UTC()}}
	for _, p := range plans {
		count := 1
		if p.stop == "accepted" {
			count = runs
		}
		for start := 0; start < count; start += block {
			x, e := batch(ctx, binary, p, start, min(block, count-start))
			if e != nil {
				return dataset{}, e
			}
			d.rows = append(d.rows, x...)
		}
	}
	return d, d.validate()
}

func (d dataset) encode() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	if e := enc.Encode(d.meta); e != nil {
		return nil, e
	}
	for _, r := range d.rows {
		if e := enc.Encode(r); e != nil {
			return nil, e
		}
	}
	return b.Bytes(), nil
}

func decode(data []byte) (dataset, error) {
	var d dataset
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	if len(lines) != runs+3 || json.Unmarshal(lines[0], &d.meta) != nil {
		return d, errState
	}
	for _, line := range lines[1:] {
		var r path
		if json.Unmarshal(line, &r) != nil {
			return d, errState
		}
		d.rows = append(d.rows, r)
	}
	canonical, e := d.encode()
	if e != nil || !bytes.Equal(data, canonical) {
		return d, errors.New("recording is not canonical")
	}
	return d, d.validate()
}

func (r path) valid(p plan, index int) bool {
	if r.Index != index || r.Stop != p.stop || r.Steps != p.requests() || len(r.Cycles) != p.rounds || r.SuccessBytes >= 1<<20 {
		return false
	}
	var sum uint64
	for _, s := range r.Cycles {
		for j := 0; j < len(s); j += 2 {
			if s[j] <= 0 || s[j] > int64(30*time.Second) || s[j+1] <= 0 || s[j+1] > 128<<10 {
				return false
			}
			sum += uint64(s[j+1])
		}
	}
	return sum < r.SuccessBytes
}

func sameBodies(x, y path) bool {
	if x.Stop != y.Stop || x.Steps != y.Steps || x.SuccessBytes != y.SuccessBytes || len(x.Cycles) != len(y.Cycles) {
		return false
	}
	for i, s := range x.Cycles {
		for k := 1; k < len(s); k += 2 {
			if s[k] != y.Cycles[i][k] {
				return false
			}
		}
	}
	return true
}
func (d dataset) validate() error {
	b, e := hex.DecodeString(d.ProductSHA256)
	if e != nil || len(b) != 32 || hex.EncodeToString(b) != d.ProductSHA256 || d.ScenarioSHA256 != scenarioHash || d.Design != design || d.Started.IsZero() || len(d.rows) != runs+2 {
		return errState
	}
	if !d.rows[0].valid(plans[0], 1) || !d.rows[runs+1].valid(plans[2], 1) {
		return errState
	}
	for i := 1; i <= runs; i++ {
		if !d.rows[i].valid(plans[1], i) || !sameBodies(d.rows[1], d.rows[i]) {
			return fmt.Errorf("inconsistent repeated path %d", i)
		}
	}
	return nil
}

func (d dataset) verify(ctx context.Context, binary string) error {
	for i, p := range plans {
		got, e := batch(ctx, binary, p, 0, 1)
		if e != nil {
			return e
		}
		if !sameBodies(got[0], d.rows[[]int{0, 1, runs + 1}[i]]) {
			return fmt.Errorf("body sizes changed for %s", p.stop)
		}
	}
	return nil
}

func save(name string, b []byte) error {
	f, e := os.OpenFile(name, os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e = errors.Join(e, f.Close()); e != nil {
		_ = os.Remove(name)
	}
	return e
}

func run(ctx context.Context, binary, out, report string) error {
	if out != "" {
		d, e := collect(ctx, binary)
		if e != nil {
			return e
		}
		b, e := d.encode()
		if e != nil {
			return e
		}
		if _, e = decode(b); e != nil {
			return e
		}
		return save(out, b)
	}
	f, e := os.Open(report)
	if e != nil {
		return e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if e != nil || len(b) > 2<<20 {
		return errors.New("invalid recording size or read")
	}
	d, e := decode(b)
	if e != nil {
		return e
	}
	if binary != "" {
		if e = d.verify(ctx, binary); e != nil {
			return e
		}
	}
	_, e = fmt.Print(d.summary(b))
	return e
}
func main() {
	binary := flag.String("binary", "", "local Go product, required to collect; optionally repeat the 3 checks when reading")
	out := flag.String("out", "", "new recording file")
	report := flag.String("report", "", "read a complete local recording")
	flag.Parse()
	if flag.NArg() != 0 || (*out == "") == (*report == "") || (*out != "" && *binary == "") {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if e := run(ctx, *binary, *out, *report); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
