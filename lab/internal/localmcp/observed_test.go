package localmcp

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestObservedBounds(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []int{0, 63, 65} {
		if c, e := OpenObserved(context.Background(), "", "", "", dir, n); e == nil || c != nil {
			t.Fatal("accepted wrong observed limit", n)
		}
	}
	for _, path := range []string{"", filepath.Join(dir, "missing")} {
		if c, e := OpenObserved(context.Background(), "", "", "", path, 64); e == nil || c != nil {
			t.Fatal("missing capture directory accepted")
		}
	}
	c := &Client{observed: true}
	if _, e := c.Decide(1, 1, "other"); e == nil {
		t.Fatal("free text action accepted")
	}
}

func TestObservedSession(t *testing.T) {
	rotation, scenario, review := localPair(t)
	binary := filepath.Join(filepath.Dir(rotation), "observe"+filepath.Ext(rotation))
	dir := t.TempDir()
	c, e := OpenObserved(context.Background(), binary, scenario, review, dir, 64)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if until, ok := c.ctx.Deadline(); !ok || time.Until(until) > 5*time.Minute || time.Until(until) < 4*time.Minute {
		t.Fatal("unexpected observed deadline")
	}
	if r, e := c.Plan(); e != nil || r.Status != "ok" || r.View.Limit != 64 {
		t.Fatal(r, e)
	}
	if r, e := c.Decide(0, 1, "advance"); e != nil || r.Status != "invalid" {
		t.Fatal(r, e)
	}
	if _, e := c.Decide(1, 1, "other"); e == nil {
		t.Fatal("unexpected free text allowed")
	}
	if r, e := c.View(); e != nil || r.View.Step != 0 {
		t.Fatal(r, e)
	}
	if r, e := c.Stop(); e != nil || r.Status != "stopped" {
		t.Fatal(r, e)
	}
	if e := c.Close(); e != nil {
		t.Fatal(e)
	}
	if e := c.Close(); e != nil {
		t.Fatal(e)
	}
	files, e := filepath.Glob(filepath.Join(dir, "session-*", "events.jsonl"))
	if e != nil || len(files) != 1 {
		t.Fatal("missing completed capture")
	}
	if _, e = os.Stat(filepath.Join(filepath.Dir(files[0]), "report.html")); e != nil {
		t.Fatal(e)
	}
}
