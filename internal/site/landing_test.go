package site

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestPristinePageDoesNotShareVisitorState(t *testing.T) {
	h, store := app(t)
	server := httptest.NewServer(h)
	defer server.Close()
	visit := client()
	_, initial := send(t, visit, "GET", server.URL+"/desk", nil, "", 200)
	q, first := read(t, visit, server.URL+"/desk/api")
	if !bytes.Equal(*h.landingHTML.body.Load(), initial) || !bytes.Equal(*h.landingJSON.body.Load(), first) {
		t.Fatal("entry missing")
	}
	id := q.Listing.Items[0].ID
	send(t, visit, "POST", server.URL+"/desk/api/tickets/"+id+"/review", http.Header{"Content-Type": {"application/json"}, "Idempotency-Key": {"test-decision"}}, `{"decision":"recheck","revision":1}`, 200)
	_, after := send(t, visit, "GET", server.URL+"/desk", nil, "", 200)
	updated, _ := read(t, visit, server.URL+"/desk/api")
	if bytes.Equal(after, initial) || !bytes.Contains(after, []byte("F-000101")) || updated.Listing.Issued != 1 || updated.Listing.Items[0].State != "recheck" {
		t.Fatal("write hidden by reuse")
	}
	other := client()
	_, second := send(t, other, "GET", server.URL+"/desk", nil, "", 200)
	_, api := read(t, other, server.URL+"/desk/api")
	if !bytes.Equal(initial, second) || !bytes.Equal(first, api) {
		t.Fatal("shared visitor state")
	}
	_, page2 := read(t, other, server.URL+"/desk/api?page=2")
	if bytes.Equal(first, page2) {
		t.Fatal("lost pagination")
	}
	if m := store.Snapshot().Total; m.Steps != 8 || m.Reviews != 1 || m.Sessions != 2 || m.Repeats != 4 {
		t.Fatal(m)
	}
}
func TestFirstPageRace(t *testing.T) {
	site, store := app(t)
	var wg sync.WaitGroup
	const n = 48
	cookies := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path := "/desk"
			if i%2 == 0 {
				path += "/api"
			}
			w := httptest.NewRecorder()
			site.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != 200 || json.Valid(w.Body.Bytes()) != (i%2 == 0) {
				t.Error("wrong format")
				return
			}
			c := w.Result().Cookies()
			if len(c) != 1 || strings.Contains(w.Body.String(), c[0].Value) {
				t.Error("cookie reused in body")
				return
			}
			cookies <- c[0].Value
		}(i)
	}
	wg.Wait()
	close(cookies)
	seen := map[string]bool{}
	for k := range cookies {
		seen[k] = true
	}
	if len(seen) != n || store.Snapshot().Total.Sessions != n {
		t.Fatal("session admission skipped")
	}
}
func TestFirstPageBudget(t *testing.T) {
	world, e := scene.Compile(config.Workshop)
	if e != nil {
		t.Fatal(e)
	}
	limits := engine.Defaults()
	limits.Bytes = 16 << 10
	store, e := engine.New(world, limits, nil)
	if e != nil {
		t.Fatal(e)
	}
	h := New(store)
	first := func(c *http.Cookie) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/desk", nil)
		if c != nil {
			r.AddCookie(c)
		}
		h.ServeHTTP(w, r)
		return w
	}
	if first(nil).Code != 200 {
		t.Fatal("cannot populate")
	}
	w := first(nil)
	cookie := w.Result().Cookies()[0]
	used := w.Body.Len()
	initial := used
	for used+initial <= limits.Bytes {
		r := first(cookie)
		if r.Code != 200 || !bytes.Equal(r.Body.Bytes(), w.Body.Bytes()) {
			t.Fatal("unexpected content")
		}
		used += initial
	}
	if first(cookie).Code != 429 || store.Snapshot().Total.Bytes != uint64(used+initial) {
		t.Fatal("quota not enforced")
	}
}
func TestFirstPageNeverReusesUnsuccessfulOrOversizedViews(t *testing.T) {
	var p firstPage
	v := scene.View{Kind: scene.Queue, Revision: 1, Listing: &scene.Listing{Page: 1}}
	for _, tc := range []struct {
		n   int
		err error
	}{{10, errors.New("render")}, {0, nil}, {16385, nil}} {
		p.render(v, func(scene.View) ([]byte, error) { return make([]byte, tc.n), tc.err })
		if p.body.Load() != nil {
			t.Fatal("ineligible data stored")
		}
	}
}
