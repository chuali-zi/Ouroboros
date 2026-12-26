package site

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func app(t testing.TB) (*Site, *engine.Store) {
	t.Helper()
	w, e := scene.Compile(config.Workshop)
	if e != nil {
		t.Fatal(e)
	}
	s, e := engine.New(w, engine.Defaults(), nil)
	if e != nil {
		t.Fatal(e)
	}
	return New(s), s
}
func client() *http.Client {
	j, _ := cookiejar.New(nil)
	return &http.Client{Jar: j, Timeout: 5 * time.Second}
}
func send(t testing.TB, c *http.Client, method, path string, headers http.Header, body string, want int) (http.Header, []byte) {
	t.Helper()
	req, e := http.NewRequest(method, path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	if headers != nil {
		req.Header = headers.Clone()
	}
	resp, e := c.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(resp.Body)
	if e != nil {
		t.Fatal(e)
	}
	if resp.StatusCode != want {
		t.Fatalf("%s %s got %d want %d: %.150s", method, path, resp.StatusCode, want, b)
	}
	return resp.Header, b
}
func read(t testing.TB, c *http.Client, path string) (scene.View, []byte) {
	t.Helper()
	h, b := send(t, c, "GET", path, nil, "", 200)
	var v scene.View
	if json.Unmarshal(b, &v) != nil || !strings.HasPrefix(h.Get("Content-Type"), "application/json") {
		t.Fatalf("expected json %.200s", b)
	}
	return v, b
}
func TestHTTPRoundTrip(t *testing.T) {
	handler, store := app(t)
	s := httptest.NewServer(handler)
	defer s.Close()
	c, other := client(), client()
	base := s.URL + "/desk/api"
	v, _ := read(t, c, base)
	if v.Listing.Total != 192 {
		t.Fatal(v)
	}
	id := v.Listing.Items[0].ID
	_, b := send(t, c, "GET", s.URL+"/desk/tickets/"+id, nil, "", 200)
	if !bytes.Contains(b, []byte(id)) {
		t.Fatal("missing record")
	}
	post := base + "/tickets/" + id + "/review"
	hdr := http.Header{"Content-Type": {"application/json"}, "Idempotency-Key": {"review-00001"}}
	body := `{"decision":"accepted","revision":1}`
	h, receipt := send(t, c, "POST", post, hdr, body, 200)
	if h.Get("X-Record-Revision") != "2" {
		t.Fatal(h)
	}
	h, replay := send(t, c, "POST", post, hdr, body, 200)
	if h.Get("Idempotency-Replayed") != "true" || !bytes.Equal(receipt, replay) {
		t.Fatal("replay")
	}
	var got scene.View
	if err := json.Unmarshal(receipt, &got); err != nil {
		t.Fatal(err)
	}
	rec := got.Record
	next, _ := read(t, c, base+"/tickets/"+rec.Next)
	if next.Detail.Handover.ID != rec.ID {
		t.Fatal("no handoff")
	}
	_, b = send(t, c, "GET", s.URL+"/desk/receipts/"+rec.ID, nil, "", 200)
	if !bytes.Contains(b, []byte(rec.Next)) || store.Snapshot().Total.Loops != 1 {
		t.Fatal("missing closure")
	}
	q, _ := read(t, other, base)
	if q.Listing.Items[0].State != "pending" {
		t.Fatal("shared state")
	}
	send(t, other, "GET", base+"/receipts/"+rec.ID, nil, "", 404)
	a, _ := read(t, c, base+"/batches/"+rec.Batch)
	if a.Group.Items[0].State != "accepted" {
		t.Fatal("batch stale")
	}
	_, b = send(t, c, "GET", s.URL+"/desk", nil, "", 200)
	if !bytes.Contains(b, []byte(rec.ID)) {
		t.Fatal("queue stale")
	}
	for _, link := range got.Links {
		if link.Method == "GET" {
			read(t, c, s.URL+link.Href)
		}
	}
}
func TestBrowserForm(t *testing.T) {
	handler, store := app(t)
	s := httptest.NewServer(handler)
	defer s.Close()
	c := client()
	h, b := send(t, c, "GET", s.URL+"/desk", nil, "", 200)
	if !strings.Contains(h.Get("Set-Cookie"), "HttpOnly") || !strings.Contains(h.Get("Set-Cookie"), "SameSite=Strict") || !strings.Contains(h.Get("Set-Cookie"), "Path=/desk;") || !bytes.Contains(b, []byte("工单列表")) {
		t.Fatal("cookie or list")
	}
	v, _ := read(t, c, s.URL+"/desk/api")
	id := v.Listing.Items[0].ID
	body := url.Values{"revision": {"1"}, "decision": {"recheck"}, "key": {"desk-" + id + "-1"}}.Encode()
	post := s.URL + "/desk/tickets/" + id + "/review"
	hdr := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Origin": {"https://invalid.example"}}
	send(t, c, "POST", post, hdr, body, 403)
	hdr.Set("Origin", s.URL)
	_, b = send(t, c, "POST", post, hdr, body, 200)
	if !bytes.Contains(b, []byte("已登记")) || !bytes.Contains(b, []byte("需复测")) {
		t.Fatal("form")
	}
	if store.Snapshot().Total.Reviews != 1 {
		t.Fatal("form did not update")
	}
}
func TestRejectedInputAndBoundaries(t *testing.T) {
	handler, store := app(t)
	s := httptest.NewServer(handler)
	defer s.Close()
	c := client()
	base := s.URL + "/desk/api"
	v, _ := read(t, c, base)
	id := v.Listing.Items[0].ID
	path := base + "/tickets/" + id + "/review"
	hdr := http.Header{"Content-Type": {"application/json"}, "Idempotency-Key": {"input-private-value"}}
	for _, b := range []string{`{}`, `{"decision":"accepted","decision":"recheck","revision":1}`, `{"Decision":"accepted","revision":1}`, `{"decision":"accepted","revision":1,"secret":"abc"}`, `{"decision":"accepted","revision":1}{}`, `{"decision":"arbitrary","revision":1}`, `null`} {
		send(t, c, "POST", path, hdr, b, 400)
	}
	send(t, c, "POST", path, hdr, strings.Repeat("a", 2049), 413)
	send(t, c, "POST", path, nil, "", 415)
	send(t, c, "GET", path, nil, "", 405)
	send(t, c, "GET", base+"?page=1&page=3", nil, "", 400)
	send(t, c, "GET", base+"?page=100", nil, "", 404)
	send(t, c, "GET", base+"/tickets/NOINPUT0", nil, "", 404)
	for _, target := range []string{"/control/snapshot", "/api/snapshot", "/metrics", "/desk/console", "/desk/api/private", "/debug/pprof/"} {
		send(t, c, "GET", s.URL+target, nil, "", 404)
	}
	hdr.Set("Origin", "https://invalid.example")
	send(t, c, "POST", path, hdr, `{"decision":"accepted","revision":1}`, 403)
	snap := store.Snapshot()
	if snap.Total.Reviews != 0 {
		t.Fatal("mutated")
	}
	b, _ := json.Marshal(snap)
	for _, secret := range []string{"input-private-value", "NOINPUT0", "arbitrary", "desk_sid", "127.0.0.1"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatalf("observer leaked %q", secret)
		}
	}
}
func BenchmarkRead(b *testing.B) {
	for _, path := range []string{"/desk", "/desk/api"} {
		b.Run(path, func(b *testing.B) {
			h, _ := app(b)
			r := httptest.NewRequest("GET", path, nil)
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if i%100 == 0 {
					if i%10000 == 0 {
						h, _ = app(b)
					}
					r = httptest.NewRequest("GET", path, nil)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != 200 {
					b.Fatal(fmt.Sprint(w.Code))
				}
				if i%100 == 0 {
					r.AddCookie(w.Result().Cookies()[0])
				}
			}
		})
	}
}

func TestDocumentReadbackWithoutWrites(t *testing.T) {
	handler, store := app(t)
	s := httptest.NewServer(handler)
	defer s.Close()
	c := client()
	base := s.URL + "/desk/api"
	q, _ := read(t, c, base)
	ticket, _ := read(t, c, base+"/tickets/"+q.Listing.Items[0].ID)
	root, _ := read(t, c, base+"/documents/"+ticket.Detail.Archive)
	peer, _ := read(t, c, base+"/documents/"+root.Sheet.Peer)
	next, _ := read(t, c, base+"/documents/"+peer.Sheet.Next)
	if peer.Sheet.Type != "verification" || root.Sheet.Output != next.Sheet.Input || next.Sheet.Before != root.Sheet.After {
		t.Fatal("document mismatch")
	}
	_, b := send(t, c, "GET", s.URL+"/desk/tickets/"+next.Sheet.Ticket, nil, "", 200)
	if !bytes.Contains(b, []byte(root.ID)) {
		t.Fatal("HTML link missing")
	}
	_, b = send(t, c, "GET", s.URL+"/desk/documents/"+root.ID, nil, "", 200)
	for _, id := range []string{ticket.ID, peer.ID, next.ID, root.Sheet.Batch} {
		if !bytes.Contains(b, []byte(id)) {
			t.Fatal("missing reference", id)
		}
	}
	x := store.Snapshot().Total
	if x.Checks != 1 || x.Documents != 4 || x.Loops != 0 || x.Reviews != 0 {
		t.Fatal(x)
	}
}
func TestEarlyRejectionsHaveNoSessionSideEffects(t *testing.T) {
	h, s := app(t)
	const post = "/desk/api/tickets/W-750001/review"
	const form = "/desk/tickets/W-750001/review"
	const origin = "http://example.com"
	for _, tc := range []struct {
		path, body string
		h          http.Header
		code       int
	}{
		{post, `{}`, http.Header{"Sec-Fetch-Site": {"same-origin", "cross-site"}}, 403},
		{post, `{}`, http.Header{"Origin": {origin, origin}}, 403},
		{post, `{}`, http.Header{"Content-Type": {"application/json"}, "Content-Encoding": {""}}, 415},
		{form, "key=test-id-1&decision=accepted&revision=01", http.Header{"Origin": {origin}, "Content-Type": {"application/x-www-form-urlencoded"}}, 400},
		{"/desk/restart", "unused=1", http.Header{"Origin": {origin}}, 400},
		{"/desk/restart", "", http.Header{"Origin": {origin}}, 303},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		r.Header = tc.h
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("%s got %d want %d", tc.path, w.Code, tc.code)
		}
	}
	if s.Snapshot().Total != (engine.Counters{}) {
		t.Fatal("rejection recorded as visit")
	}
}
