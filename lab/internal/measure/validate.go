package measure

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

type Summary struct {
	Final      Report
	Digest     string
	Samples    int
	LargestGap time.Duration
	MaxActive  int
	LowRSS     int64
}

func (r Report) valid() error {
	version := strings.Fields(r.Product)
	if len(version) < 2 || version[0] != "Ouroboros" || r.Started.IsZero() || r.At.Before(r.Started) || r.Error != "" {
		return errors.New("invalid start or reported failure")
	}
	if _, e := hex.DecodeString(r.SHA); e != nil || len(r.SHA) != 64 {
		return errors.New("invalid product SHA-256")
	}
	if r.Occupied < 0 || r.Occupied > 128 || r.Pairs < 0 || r.Pairs > 100000 || r.Ring < 0 || r.Ring > 128 || r.Steps >= 1<<40 {
		return errors.New("invalid size")
	}
	if uint64(r.Ring)+r.Rotated != r.Steps+r.Expired || uint64(2*r.Pairs) != r.Expired+uint64(r.Occupied) {
		return errors.New("event or session conservation failed")
	}
	if r.Signals > 0 {
		// Four signals per pair, plus a second order except when the series
		// resolves at round one. Case numbers are zero-based.
		expected := uint64(5*r.Pairs - (r.Pairs+11)/13)
		if r.Signals != expected || r.SignalLost != r.Signals-min(r.Signals, uint64(256)) {
			return errors.New("incorrect signal counts or window rotation")
		}
	}
	if r.PeakRSS < r.RSS || r.PeakRSS < 0 || r.Max < 0 || r.Loops > r.Replays || r.Swept && r.Occupied != 0 {
		return errors.New("resource or operation contradiction")
	}
	if r.Pairs == 0 {
		if r.Steps != 0 || r.Phase != "started" {
			return errors.New("empty progress")
		}
		return nil
	}
	if r.Expected404 > r.Steps || r.Expected404 < uint64(r.Pairs) || r.Replays == 0 || r.Steps < r.Replays*2+r.Expected404 || r.Phase == "started" {
		return errors.New("inconsistent trial counts")
	}
	prev := int64(0)
	for _, q := range []int64{r.Median, r.P95, r.P99} {
		if q == -1 {
			q = 100010
		}
		if q < prev || q < 10 || q > 100010 || q%10 != 0 || q-10 > r.Max {
			return errors.New("invalid latency bucket")
		}
		prev = q
	}
	// Earlier snapshots omit the write total and response byte count. A trial
	// always retries each committed decision exactly once.
	if r.Bytes != 0 && r.Reviews != r.Replays {
		return errors.New("missing retry")
	}
	return nil
}
func (r Report) after(p Report) error {
	if p.Phase == "finished" || r.Phase == "started" || p.Phase == "draining" && r.Phase != "finished" {
		return errors.New("invalid phase transition")
	}
	if p.SHA != r.SHA || p.Product != r.Product || !p.Started.Equal(r.Started) || r.At.Before(p.At) {
		return errors.New("run identity or clock changed")
	}
	if r.Signals < p.Signals || r.SignalLost < p.SignalLost || r.Pairs < p.Pairs || r.Steps < p.Steps || r.Expired < p.Expired || r.Rotated < p.Rotated || r.Replays < p.Replays || r.Checks < p.Checks || r.Loops < p.Loops || r.Docs < p.Docs || r.Bytes < p.Bytes || r.PeakRSS < p.PeakRSS || r.Max < p.Max || r.Expected404 < p.Expected404 || r.Issued < p.Issued || r.Resolved < p.Resolved || r.Halted < p.Halted || r.DistinctOrigins < p.DistinctOrigins || r.Longest < p.Longest {
		return errors.New("cumulative counter decreased")
	}
	if p.Phase == "draining" && (!r.Swept || p.Steps != r.Steps || p.Pairs != r.Pairs) {
		return errors.New("invalid drainage")
	}
	return nil
}

// Analyze verifies serialized evidence available after the run. It does
// not reconstruct per-request timing or independently attest to host uptime.
func Analyze(reader io.Reader, allowPartial bool) (Summary, error) {
	var out Summary
	h := sha256.New()
	scanner := bufio.NewScanner(io.TeeReader(reader, h))
	for scanner.Scan() {
		var r Report
		d := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		d.DisallowUnknownFields()
		if e := d.Decode(&r); e != nil {
			return out, e
		}
		if e := d.Decode(&struct{}{}); e != io.EOF {
			return out, errors.New("trailing row data")
		}
		switch r.Phase {
		case "started", "running", "draining", "finished":
		default:
			return out, fmt.Errorf("unexpected phase %q at line %d", r.Phase, out.Samples+1)
		}
		if e := r.valid(); e != nil {
			return out, fmt.Errorf("line %d: %w", out.Samples+1, e)
		}
		if out.Samples == 0 {
			if r.Phase != "started" {
				return out, errors.New("missing initial snapshot")
			}
		} else {
			if e := r.after(out.Final); e != nil {
				return out, fmt.Errorf("line %d: %w", out.Samples+1, e)
			}
			out.LargestGap = max(out.LargestGap, r.At.Sub(out.Final.At))
		}
		if r.RSS > 0 && (out.LowRSS == 0 || r.RSS < out.LowRSS) {
			out.LowRSS = r.RSS
		}
		out.MaxActive = max(out.MaxActive, r.Occupied)
		out.Final = r
		out.Samples++
	}
	if err := scanner.Err(); err != nil {
		return out, err
	}
	if out.Samples < 2 || !allowPartial && out.Final.Phase != "finished" {
		return out, errors.New("incomplete log")
	}
	out.Digest = hex.EncodeToString(h.Sum(nil))
	return out, nil
}
