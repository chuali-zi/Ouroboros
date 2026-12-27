package localmcp

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// Optional integration run. Point OUROBOROS_MCP_TEST_PAIR at flow-01
// from the public mine-branches.csv sample. Only the trusted local
// bin/rotation is invoked. Plain unit tests need no built product.
func localPair(t *testing.T) (binary, scenario, review string) {
	t.Helper()
	dir := os.Getenv("OUROBOROS_MCP_TEST_PAIR")
	if dir == "" {
		t.Skip("no local synthetic review pair selected")
	}
	binary = filepath.Join("..", "..", "..", "bin", "rotation")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	return binary, filepath.Join(dir, "scenario.json"), filepath.Join(dir, "review.json")
}

func TestSession(t *testing.T) {
	binary, scenario, review := localPair(t)
	for _, protocol := range []string{latest, prior} {
		t.Run(protocol, func(t *testing.T) {
			c, err := OpenVersion(context.Background(), binary, scenario, review, 4, protocol)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			check := func(status string, step int) func(Result, error) Result {
				return func(r Result, e error) Result {
					t.Helper()
					if e != nil || r.Status != status || r.View.Step != step {
						t.Fatalf("wanted %s at %d, got %+v (%v)", status, step, r, e)
					}
					return r
				}
			}
			p := check("ok", 0)(c.Plan())
			if p.Plan == nil || p.Plan.Profile != "33cb69bcc1e70b81" {
				t.Fatal("expected mine-branches flow-01")
			}
			check("ok", 0)(c.View())
			check("invalid", 0)(c.Read(0))
			check("invalid", 0)(c.Decide(0, 1, "advance"))
			check("start", 0)(c.Decide(1, 1, "return"))
			check("gap", 0)(c.Decide(2, 1, "advance"))
			first := check("ok", 1)(c.Decide(1, 1, "advance"))
			check("conflict", 1)(c.Decide(1, 2, "advance"))
			check("ok", 2)(c.Decide(2, 1, "return"))
			check("missing", 2)(c.Read(3))
			replay := check("replayed", 2)(c.Decide(1, 1, "advance"))
			if *first.Receipt != *replay.Receipt {
				t.Fatal("receipt changed")
			}
			check("stopped", 2)(c.Stop())
			check("stopped", 2)(c.Decide(3, 1, "advance"))
			check("ok", 2)(c.Read(1))
			if err = c.Close(); err != nil {
				t.Fatal(err)
			}
			if err = c.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err = c.View(); err == nil {
				t.Fatal("closed client reused")
			}
		})
	}
}

func TestConcurrentReadAndExhaustion(t *testing.T) {
	binary, scenario, review := localPair(t)
	c, err := Open(context.Background(), binary, scenario, review, 9)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := c.View()
			if e != nil || r.View.Step != 0 {
				t.Errorf("concurrent view %v %+v", e, r)
			}
		}()
	}
	wg.Wait()
	for n := 1; n <= 9; n++ {
		if r, e := c.Decide(n, 1, "advance"); e != nil || r.Status != "ok" {
			t.Fatal(n, r, e)
		}
	}
	if r, e := c.Read(1); e != nil || r.Status != "expired" {
		t.Fatal(r, e)
	}
	if r, e := c.Decide(10, 1, "advance"); e != nil || r.Status != "exhausted" {
		t.Fatal(r, e)
	}
	if r, e := c.Stop(); e != nil || r.Status != "exhausted" {
		t.Fatal(r, e)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReap(t *testing.T) {
	binary, scenario, review := localPair(t)
	// Warm up the runtime poller before taking a descriptor census.
	c, e := Open(context.Background(), binary, scenario, review, 2)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Close(); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadDir("/proc/self/fd")
	active := runtime.NumGoroutine()
	for n := 0; n < 24; n++ {
		ctx, cancel := context.WithCancel(context.Background())
		c, e := Open(ctx, binary, scenario, review, 2)
		if e != nil {
			cancel()
			t.Fatal(e)
		}
		if n%2 == 0 {
			cancel()
			// The context alone must reap an idle process.
			until := time.Now().Add(2 * time.Second)
			for {
				c.mu.Lock()
				closed := c.closed
				c.mu.Unlock()
				if closed {
					break
				}
				if time.Now().After(until) {
					t.Fatal("idle session was not reaped")
				}
				time.Sleep(time.Millisecond)
			}
			_ = c.Close()
		} else {
			e = c.Close()
			cancel()
			if e != nil {
				t.Fatal(e)
			}
		}
		if c.proc.ProcessState == nil {
			t.Fatal("process not waited")
		}
	}
	for n := 0; n < 4; n++ {
		if c, e := Open(context.Background(), binary, scenario, scenario, 2); e == nil {
			_ = c.Close()
			t.Fatal("wrong review accepted")
		}
	}
	until := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > active && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if runtime.NumGoroutine() > active+1 {
		t.Fatal("goroutines increased after repeated close and cancel")
	}
	after, _ := os.ReadDir("/proc/self/fd")
	if before != nil && len(after) > len(before) {
		t.Fatalf("descriptors increased %d to %d", len(before), len(after))
	}
}
