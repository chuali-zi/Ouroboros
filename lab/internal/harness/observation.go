package harness

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
)

// Measurement counts the response body only. A tag is opaque, process-local,
// and used for the immediate conditional request. It must not be exported.
type Measurement struct {
	Status int
	Bytes  int
	Tag    string
}

type Window struct {
	Snapshot
	Signals SignalFeed
}

func (p *Product) MeasureSnapshot(ctx context.Context, tag string) (Window, Measurement, error) {
	var x Window
	m, e := p.readObservation(ctx, "snapshot", tag, &x)
	return x, m, e
}
func (p *Product) MeasureSignals(ctx context.Context, after uint64, tag string) (SignalFeed, Measurement, error) {
	var x SignalFeed
	m, e := p.readObservation(ctx, "signals?after="+strconv.FormatUint(after, 10), tag, &x)
	return x, m, e
}
func (p *Product) readObservation(ctx context.Context, resource, prior string, dst any) (Measurement, error) {
	var m Measurement
	req, e := http.NewRequestWithContext(ctx, "GET", p.observer+"/control/"+resource, nil)
	if e != nil {
		return m, e
	}
	req.Header.Set("Authorization", "Bearer "+p.key)
	if prior != "" {
		req.Header.Set("If-None-Match", prior)
	}
	resp, e := p.Client().http.Do(req)
	if e != nil {
		return m, errors.New("observer unavailable")
	}
	defer resp.Body.Close()
	const maxBody = 2 << 20
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if e != nil {
		return m, e
	}
	m = Measurement{Status: resp.StatusCode, Bytes: len(b), Tag: resp.Header.Get("ETag")}
	if m.Status == http.StatusNotModified && prior != "" && m.Tag == prior && len(b) == 0 {
		return m, nil
	}
	if m.Status != http.StatusOK || len(b) > maxBody {
		return m, errors.New("unexpected observer response")
	}
	return m, json.Unmarshal(b, dst)
}
