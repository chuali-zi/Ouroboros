package engine

import (
	"encoding/json"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"testing"
)

func doc(id string) scene.Request { return scene.Request{Kind: scene.Document, ID: id} }
func read(t testing.TB, s *Store, k string, r scene.Request) scene.View {
	t.Helper()
	x := s.Do(k, r, encode)
	if x.Status != 200 {
		t.Fatalf("read %v: %s", r, x.Fault)
	}
	var v scene.View
	if err := json.Unmarshal(x.Body, &v); err != nil {
		t.Fatal(err)
	}
	return v
}
func TestTrailOrder(t *testing.T) {
	for _, tc := range []struct {
		path string
		want uint64
	}{
		{"tpnr", 1}, {"tptppnnnrrtpnr", 1}, {"tpnrQQr", 1}, {"pntnr", 0}, {"tnpr", 0}, {"tprn", 0}, {"tttnr", 0}, {"tpor", 0}, {"tqnr", 0}, {"tpnx", 0}, {"tpnxr", 1}, {"tpQQnr", 1}, {"tprnr", 1}, {"tptonr", 1}, {"tepnr", 1}, {"tpppnr", 1}, {"tpnnr", 1}, {"r", 0},
	} {
		t.Run(tc.path, func(t *testing.T) {
			l := Defaults()
			l.Writes = 0
			s, k, r := fixture(t, l, nil)
			source := scene.Request{Kind: scene.Ticket, ID: r.ID}
			td := read(t, s, k, source).Detail
			if td.CanReview {
				t.Fatal("write flag")
			}
			paths := map[rune]scene.Request{'r': source, 'x': {Kind: scene.Ticket, ID: td.Next}, 't': doc(td.Archive), 'p': doc("D-0001I01V"), 'n': doc("D-0001I02T"), 'o': doc("D-0002I02T"), 'q': doc("D-0002I01V"), 'e': doc("D-0001I24T"), 'Q': queue}
			n := 0
			for _, c := range tc.path {
				read(t, s, k, paths[c])
				if paths[c].Kind == scene.Document {
					n++
				}
			}
			ss := s.Snapshot()
			m := ss.Total
			if m.Checks != tc.want || ss.Active[0].Checks != int(tc.want) || m.Documents != uint64(n) || m.Loops != 0 || m.Reviews != 0 || ss.Active[0].Revision != 1 {
				t.Fatal(m)
			}
			count := 0
			for _, e := range ss.Events {
				if e.TraceStep == "source" {
					if e.TraceStart <= 0 || ss.Events[e.TraceStart-1].TraceStep != "open" || e.Trace != "D-0001I01T" || e.Object != td.ID {
						t.Fatal(e)
					}
					count++
				}
			}
			if count != int(tc.want) {
				t.Fatal(count)
			}
		})
	}
}
func TestTrailIsolationAndDeduplication(t *testing.T) {
	s, k, r := fixture(t, Defaults(), nil)
	other := s.Do("", queue, encode).Cookie
	source := scene.Request{Kind: scene.Ticket, ID: r.ID}
	ticket := read(t, s, k, source).Detail
	d := read(t, s, k, doc(ticket.Archive)).Sheet
	read(t, s, other, doc(d.Peer))
	read(t, s, k, doc(d.Next))
	read(t, s, k, source)
	if s.Snapshot().Total.Checks != 0 {
		t.Fatal("foreign read counted")
	}
	receipt := read(t, s, k, r).Record
	ad := read(t, s, k, doc(receipt.Archive)).Sheet
	read(t, s, k, doc(d.Peer))
	read(t, s, k, doc(ad.Next))
	read(t, s, k, source)
	if s.Snapshot().Total.Checks != 0 {
		t.Fatal("different archive counted")
	}
	for _, v := range []*scene.Sheet{ad, d} {
		for _, a := range []string{v.ID, v.Peer, v.Next} {
			read(t, s, k, doc(a))
		}
		read(t, s, k, source)
	}
	if m := s.Snapshot().Total; m.Checks != 1 || m.Loops != 0 || m.Reviews != 1 {
		t.Fatal(m)
	}
}
