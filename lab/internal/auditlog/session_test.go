package auditlog

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/chuali-zi/Ouroboros/lab/internal/localmcp"
)

type session struct {
	binary, scenario, review, dir string
	calls                         []localmcp.Result
}

func (s session) check() (Info, error) {
	return Check(context.Background(), s.binary, s.scenario, s.review, s.dir, s.calls)
}

// Opt-in, same public fixture as the localmcp tests. Only observe is
// started. All writes and deliberate file changes stay in t.TempDir().
func capture(t *testing.T, arm string) session {
	t.Helper()
	pair := os.Getenv("OUROBOROS_MCP_TEST_PAIR")
	if pair == "" {
		t.Skip("no synthetic review pair selected")
	}
	binary := filepath.Join("..", "..", "..", "bin", "observe")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	s := session{binary: binary, scenario: filepath.Join(pair, "scenario.json"), review: filepath.Join(pair, "review.json"), dir: t.TempDir()}
	c, e := localmcp.OpenObserved(context.Background(), binary, s.scenario, s.review, s.dir, limit)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	push := func(r localmcp.Result, e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
		s.calls = append(s.calls, r)
	}
	push(c.Plan())
	if s.calls[0].Plan.Profile != "33cb69bcc1e70b81" {
		t.Fatal("select mine-branches flow-01")
	}
	step := 0
	advance := func(slot int) { step++; push(c.Decide(step, slot, "advance")) }
	if arm == "carried" {
		advance(1)
		step++
		push(c.Decide(step, 1, "return"))
	}
	for range s.calls[0].Plan.Stages {
		advance(1)
	}
	n := step
	switch arm {
	case "normal":
		push(c.Read(n))
		advance(1)
		push(c.Stop())
	case "carried":
		push(c.Read(n))
		push(c.Decide(n, 1, "advance"))
		push(c.Read(n))
		advance(1)
	case "late":
		advance(1)
		push(c.Read(n))
	case "other":
		push(c.Read(n))
		advance(2)
		push(c.Read(n))
		push(c.Stop())
	case "refused":
		push(c.Decide(0, 1, "advance"))
		push(c.Decide(n+2, 1, "advance"))
		push(c.Read(n + 1))
		push(c.Decide(n, 2, "advance"))
	case "terminal":
		push(c.Stop())
		push(c.View())
	}
	if _, e := s.check(); e == nil {
		t.Fatal("accepted unfinished capture")
	}
	if e = c.Close(); e != nil {
		t.Fatal(e)
	}
	return s
}

func TestObservedLog(t *testing.T) {
	for _, trial := range []struct {
		arm             string
		early, followed int
	}{
		{"normal", 1, 1}, {"carried", 1, 1}, {"late", 0, 0}, {"other", 1, 0}, {"refused", 0, 0},
	} {
		t.Run(trial.arm, func(t *testing.T) {
			s := capture(t, trial.arm)
			got, e := s.check()
			if e != nil {
				t.Fatal(e)
			}
			_, raw, _, e := files(s.dir)
			if e != nil {
				t.Fatal(e)
			}
			if got != (Info{sum(raw), len(raw), trial.early, trial.followed}) {
				t.Fatal(got)
			}
		})
	}
}

func TestUnverifiableSession(t *testing.T) {
	if _, e := capture(t, "terminal").check(); e == nil {
		t.Fatal("accepted actions past first stop")
	}
	s := capture(t, "normal")
	name, trace, page, e := files(s.dir)
	if e != nil {
		t.Fatal(e)
	}
	bad := func() {
		t.Helper()
		if info, e := s.check(); e == nil || info != (Info{}) {
			t.Fatal("accepted altered evidence", info)
		}
	}
	write := func(file string, data []byte) {
		t.Helper()
		if e := os.WriteFile(file, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	html := filepath.Join(filepath.Dir(name), "report.html")
	write(name, trace[:len(trace)-1])
	bad()
	write(name, trace)
	write(html, append(page, ' '))
	bad()
	write(html, page)
	last := len(s.calls) - 1
	s.calls[last-1].Receipt.Added++
	bad()
	s.calls[last-1].Receipt.Added--
	if _, e := s.check(); e != nil {
		t.Fatal("failed after restoring both files and calls", e)
	}
	write(filepath.Join(s.dir, "extra"), []byte("test"))
	bad()
}
