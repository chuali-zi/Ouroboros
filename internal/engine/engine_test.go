package engine

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

var queue = scene.Request{Kind: scene.Queue, Page: 1}

func encode(v scene.View) ([]byte, error) { return json.Marshal(v) }
func fixture(t testing.TB, l Limits, c func() time.Time) (*Store, string, scene.Request) {
	t.Helper()
	w, e := scene.Compile(config.Workshop)
	if e != nil {
		t.Fatal(e)
	}
	s, e := New(w, l, c)
	if e != nil {
		t.Fatal(e)
	}
	x := s.Do("", queue, encode)
	if x.Status != 200 || x.Cookie == "" {
		t.Fatal(x.Fault)
	}
	var v scene.View
	if err := json.Unmarshal(x.Body, &v); err != nil {
		t.Fatal(err)
	}
	return s, x.Cookie, scene.Request{Kind: scene.Review, ID: v.Listing.Items[0].ID, Revision: 1, Decision: "accepted", Key: "review-000001"}
}
func TestNoPartialPublication(t *testing.T) {
	l := Defaults()
	l.Bytes = 16384
	s, k, r := fixture(t, l, nil)
	x := s.Do(k, r, func(scene.View) ([]byte, error) { return nil, errors.New("fail") })
	if x.Status != 500 || s.Snapshot().Total.Reviews != 0 {
		t.Fatal(x)
	}
	x = s.Do(k, r, func(scene.View) ([]byte, error) { return make([]byte, l.Bytes), nil })
	snap := s.Snapshot()
	if x.Status != 429 || snap.Active[0].Revision != 1 || snap.Total.Reviews != 0 || snap.Total.Limited != 1 {
		t.Fatal(snap.Total)
	}
	if y := s.Do(k, queue, encode); y.Status != 429 {
		t.Fatal(y)
	}
}
func TestConcurrentExactlyOnce(t *testing.T) {
	s, k, r := fixture(t, Defaults(), nil)
	var wg sync.WaitGroup
	out := make([]Response, 64)
	for i := range out {
		wg.Add(1)
		go func(n int) { defer wg.Done(); out[n] = s.Do(k, r, encode) }(i)
	}
	wg.Wait()
	for _, y := range out {
		if y.Status != 200 || string(y.Body) != string(out[0].Body) {
			t.Fatal(y.Status)
		}
	}
	snap := s.Snapshot()
	if snap.Total.Reviews != 1 || snap.Total.Replays != 63 || snap.Active[0].Revision != 2 {
		t.Fatal(snap.Total)
	}
}
func TestBranchClosure(t *testing.T) {
	s, k, r := fixture(t, Defaults(), nil)
	x := s.Do(k, r, encode)
	var v scene.View
	if err := json.Unmarshal(x.Body, &v); err != nil {
		t.Fatal(err)
	}
	a := scene.Request{Kind: scene.Receipt, ID: v.ID}
	b := scene.Request{Kind: scene.Ticket, ID: v.Record.Next}
	for _, q := range []scene.Request{a, a, b, b, r} {
		if y := s.Do(k, q, encode); y.Status != 200 {
			t.Fatal(y.Status)
		}
	}
	if m := s.Snapshot().Total; m.Handoffs != 1 || m.Loops != 0 {
		t.Fatal(m)
	}
	for _, q := range []scene.Request{a, b, a} {
		s.Do(k, q, encode)
	}
	if m := s.Snapshot().Total; m.Loops != 1 || m.Handoffs != 1 || m.Replays != 1 {
		t.Fatal(m)
	}
}
func TestTimeAndCapacity(t *testing.T) {
	now := time.Unix(12, 0)
	l := Defaults()
	l.Sessions = 1
	l.IdleSeconds = 4
	l.LifetimeSeconds = 7
	s, k, r := fixture(t, l, func() time.Time { return now })
	if x := s.Do("", queue, encode); x.Status != 503 {
		t.Fatal("admission")
	}
	now = now.Add(3 * time.Second)
	s.Do(k, queue, encode)
	now = now.Add(3 * time.Second)
	s.Do(k, queue, encode)
	x := s.Do(k, r, func(v scene.View) ([]byte, error) { now = now.Add(time.Second); return encode(v) })
	if x.Status != 410 || s.Snapshot().Total.Reviews != 0 {
		t.Fatal(x)
	}
	y := s.Do("", queue, encode)
	if y.Cookie == k || y.Status != 200 {
		t.Fatal(y)
	}
	now = now.Add(4 * time.Second)
	if x := s.Do(y.Cookie, queue, encode); x.Status != 410 {
		t.Fatal("idle expiry")
	}
	if m := s.Snapshot().Total; m.Expired != 2 {
		t.Fatal(m)
	}
}
func TestRingAndLimits(t *testing.T) {
	l := Defaults()
	l.Steps = 36
	l.Events = 16
	s, k, _ := fixture(t, l, nil)
	var wg sync.WaitGroup
	for n := 0; n < 72; n++ {
		wg.Add(1)
		go func() { defer wg.Done(); s.Do(k, queue, encode); s.Snapshot() }()
	}
	wg.Wait()
	m := s.Snapshot()
	if len(m.Events) != 16 || m.Overwritten != 20 || m.Events[0].Seq != 21 || m.Total.Steps != 36 || m.Total.Limited != 1 || m.Total.Refused != 37 {
		t.Fatal(m.Total)
	}
}
func TestSessionsDoNotBlockEachOther(t *testing.T) {
	s, k, r := fixture(t, Defaults(), nil)
	ready, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		s.Do(k, r, func(v scene.View) ([]byte, error) { close(ready); <-release; return encode(v) })
	}()
	<-ready
	second := make(chan Response, 1)
	go func() { second <- s.Do("", queue, encode) }()
	select {
	case x := <-second:
		if x.Status != 200 {
			t.Error(x.Fault)
		}
	case <-time.After(2 * time.Second):
		t.Error("blocked across sessions")
	}
	close(release)
	<-done
}

// Each block admits 128 fresh sessions and reclaims them. The per-call
// result includes amortized cleanup, and no observer snapshot or network I/O.
func BenchmarkSession(b *testing.B) {
	w, err := scene.Compile(config.Workshop)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Unix(1, 0)
	l := Defaults()
	s, err := New(w, l, func() time.Time { return now })
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if n > 0 && n%l.Sessions == 0 {
			now = now.Add(time.Duration(l.IdleSeconds) * time.Second)
			s.Sweep()
		}
		y := s.Do("", queue, encode)
		if y.Status != 200 || y.Cookie == "" {
			b.Fatal(y.Status)
		}
	}
}

// Identical six-request paths for every iteration, including rendered JSON
// and points recorded by the signal window. No network or browser timing.
func BenchmarkReadbackJourney(b *testing.B) {
	w, err := scene.Compile(config.Workshop)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Unix(1, 0)
	l := Defaults()
	s, e := New(w, l, func() time.Time { return now })
	if e != nil {
		b.Fatal(e)
	}
	root := scene.Request{Kind: scene.Ticket, ID: "W-750001"}
	reqs := []scene.Request{root, doc("D-0001I01T"), doc("D-0001I01V"), doc("D-0001I02T"), root}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i > 0 && i%l.Sessions == 0 {
			now = now.Add(time.Duration(l.IdleSeconds) * time.Second)
			s.Sweep()
		}
		k := s.Do("", queue, encode).Cookie
		for _, req := range reqs {
			if r := s.Do(k, req, encode); r.Status != 200 {
				b.Fatal(r.Status)
			}
		}
	}
	b.StopTimer()
	if s.Snapshot().Total.Checks != uint64(b.N) {
		b.Fatal("missing readbacks")
	}
}
