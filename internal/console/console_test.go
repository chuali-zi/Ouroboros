package console

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const secret = "only-tests-not-a-secret-000000000000000000000"
const host = "127.0.0.1:12345"
const endpoint = "/control/snapshot"

func example(t testing.TB) (*Console, *engine.Store, *time.Time) {
	t.Helper()
	now := time.Unix(1, 0).UTC()
	w, e := scene.Compile(config.Workshop)
	if e != nil {
		t.Fatal(e)
	}
	store, e := engine.New(w, engine.Defaults(), func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	c, e := New(store, "http://127.0.0.1:12344/desk", secret, "test")
	if e != nil {
		t.Fatal(e)
	}
	return c, store, &now
}
func get(c *Console, method, path string, h http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Host = host
	req.Header = h.Clone()
	w := httptest.NewRecorder()
	c.ServeHTTP(w, req)
	return w
}
func TestReadOnlyAndBoundaries(t *testing.T) {
	c, _, _ := example(t)
	for _, tc := range []struct {
		method, path string
		headers      http.Header
		want         int
	}{
		{"GET", endpoint, nil, 401},
		{"GET", endpoint + "?key=untrusted", nil, 400},
		{"GET", endpoint + "?", nil, 400},
		{"GET", "/desk", nil, 404},
		{"POST", endpoint, http.Header{"Authorization": {"Bearer " + secret}}, 405},
		{"GET", endpoint, http.Header{"Authorization": {secret}}, 401},
		{"GET", endpoint, http.Header{"Authorization": {"Bearer " + secret, "Bearer " + secret}}, 401},
		{"GET", endpoint, http.Header{"Authorization": {"Bearer " + secret}, "Origin": {"http://" + host, "http://example.invalid"}}, 403},
		{"GET", endpoint, http.Header{"Authorization": {"Bearer " + secret}, "Sec-Fetch-Site": {"same-origin", "none"}}, 403},
		{"GET", endpoint, http.Header{"Authorization": {"Bearer " + secret}, "Sec-Fetch-Site": {"cross-site"}}, 403},
		{"GET", endpoint, http.Header{"Authorization": {"Bearer " + secret}, "Origin": {"http://" + host}}, 200},
	} {
		w := get(c, tc.method, tc.path, tc.headers)
		if w.Code != tc.want || strings.Contains(w.Body.String(), secret) || w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Cache-Control") != "private, no-store" {
			t.Errorf("%s %s code %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
		if w.Code != 200 && w.Header().Get("ETag") != "" {
			t.Fatal("metadata disclosed")
		}
	}
}
func TestStaticShellDoesNotIncludeCredentialsOrLiveVisits(t *testing.T) {
	c, s, _ := example(t)
	out := s.Do("", scene.Request{Kind: scene.Queue, Page: 1}, render)
	w := get(c, "GET", "/", nil)
	h := sha256.Sum256(script)
	tag := "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), tag) || strings.Contains(body, secret) || strings.Contains(body, out.Cookie) || strings.Contains(body, s.Snapshot().Active[0].ID) || strings.Contains(body, "@@") || !strings.Contains(body, "DEMO-02") {
		t.Fatal("unexpected observer shell")
	}
}
func render(v scene.View) ([]byte, error) { return json.Marshal(v) }
func TestNoCopyWhenUnchanged(t *testing.T) {
	c, s, now := example(t)
	h := http.Header{"Authorization": {"Bearer " + secret}}
	changed := func() {
		t.Helper()
		w := get(c, "GET", endpoint, h)
		tag := w.Header().Get("ETag")
		if tag == "" || tag == h.Get("If-None-Match") || w.Code != 200 || !json.Valid(w.Body.Bytes()) {
			t.Fatalf("new response missing, status %d", w.Code)
		}
		h.Set("If-None-Match", tag)
		*now = now.Add(time.Second)
		w = get(c, "GET", endpoint, h)
		if w.Code != 304 || w.Body.Len() != 0 || w.Header().Get("ETag") != tag {
			t.Fatalf("unnecessary refresh %d", w.Code)
		}
	}
	changed()
	s.Do("no-session", scene.Request{Kind: scene.Ticket}, render)
	changed()
	s.Do("", scene.Request{Kind: scene.Queue, Page: 1}, render)
	changed()
	*now = now.Add(12 * time.Minute)
	changed()
	if s.Snapshot().Total.Expired != 1 {
		t.Fatal("expiry missing")
	}
}
func BenchmarkRefresh(b *testing.B) {
	c, s, _ := example(b)
	for i := 0; i < 8; i++ {
		k := ""
		for j := 0; j < 128; j++ {
			v := s.Do(k, scene.Request{Kind: scene.Queue, Page: 1}, render)
			if v.Status != 200 {
				b.Fatal(v.Status)
			}
			if k == "" {
				k = v.Cookie
			}
		}
	}
	req := httptest.NewRequest("GET", endpoint, nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	first := httptest.NewRecorder()
	c.ServeHTTP(first, req)
	for _, tc := range []struct {
		name, tag string
		code      int
	}{{"full", "", 200}, {"unchanged", first.Header().Get("ETag"), 304}} {
		b.Run(tc.name, func(b *testing.B) {
			req.Header.Set("If-None-Match", tc.tag)
			b.ReportAllocs()
			n := 0
			for i := 0; i < b.N; i++ {
				w := httptest.NewRecorder()
				c.ServeHTTP(w, req)
				if w.Code != tc.code {
					b.Fatal(w.Code)
				}
				n = w.Body.Len()
			}
			b.ReportMetric(float64(n), "body-B/op")
		})
	}
}

func TestSignalCursor(t *testing.T) {
	c, s, _ := example(t)
	q := s.Do("", scene.Request{Kind: scene.Queue, Page: 1}, render)
	v := s.Do(q.Cookie, scene.Request{Kind: scene.Review, ID: "W-750001", Decision: "accepted", Revision: 1, Key: "test-unique"}, render)
	if v.Status != 200 {
		t.Fatal(v.Status)
	}
	auth := http.Header{"Authorization": {"Bearer " + secret}}
	for _, test := range []struct {
		url         string
		headers     http.Header
		code, items int
	}{
		{"/control/signals", nil, 401, 0},
		{"/control/signals?after=0", auth, 200, 1},
		{"/control/signals", auth, 200, 1},
		{"/control/signals?after=1", auth, 200, 0},
		{"/control/signals?after=01", auth, 400, 0},
		{"/control/signals?after=-1", auth, 400, 0},
		{"/control/signals?after=1&after=1", auth, 400, 0},
		{"/control/signals?key=test", auth, 400, 0},
		{"/control/signals?after=18446744073709551616", auth, 400, 0},
	} {
		r := get(c, "GET", test.url, test.headers)
		if r.Code != test.code {
			t.Errorf("%s %d", test.url, r.Code)
		}
		if r.Code == 200 {
			var feed engine.SignalFeed
			if err := json.Unmarshal(r.Body.Bytes(), &feed); err != nil || len(feed.Items) != test.items || feed.Latest != 1 {
				t.Fatal("wrong signal page")
			}
		}
	}
}

func TestSignalValidatorTracksCursorAndAuthorization(t *testing.T) {
	c, s, now := example(t)
	h := http.Header{"Authorization": {"Bearer " + secret}}
	const zero = "/control/signals?after=0"
	const one = "/control/signals?after=1"
	observe := func(path string, code int) string {
		t.Helper()
		w := get(c, "GET", path, h)
		tag := w.Header().Get("ETag")
		if w.Code != code || tag == "" || w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("%s unexpected response %d", path, w.Code)
		}
		if code == 304 && w.Body.Len() != 0 || code == 200 && !json.Valid(w.Body.Bytes()) {
			t.Fatal("unexpected response body")
		}
		return tag
	}
	initial := observe(zero, 200)
	h.Set("If-None-Match", initial)
	observe(zero, 304)
	q := s.Do("", scene.Request{Kind: scene.Queue, Page: 1}, render)
	*now = now.Add(time.Second)
	observe(zero, 304)
	observe(endpoint, 200)
	if tag := observe(one, 200); tag == initial {
		t.Fatal("cursor not represented in ETag")
	}
	v := s.Do(q.Cookie, scene.Request{Kind: scene.Review, ID: "W-750001", Revision: 1, Decision: "accepted", Key: "signal-etag-1"}, render)
	if v.Status != 200 {
		t.Fatal(v.Status)
	}
	next := observe(zero, 200)
	if next == initial {
		t.Fatal("missing change")
	}
	h.Set("If-None-Match", next)
	observe(zero, 304)
	fresh := observe(one, 200)
	h.Set("If-None-Match", fresh)
	observe(one, 304)
	h.Set("If-None-Match", strings.TrimPrefix(fresh, "W/"))
	observe(one, 304)
	h.Add("If-None-Match", initial)
	observe(one, 200)
	h.Set("If-None-Match", fresh)
	for _, x := range []http.Header{
		{"If-None-Match": {fresh}},
		{"Authorization": {"Bearer " + secret}, "If-None-Match": {fresh}, "Sec-Fetch-Site": {"cross-site"}},
	} {
		w := get(c, "GET", one, x)
		if w.Code != 401 && w.Code != 403 || w.Header().Get("ETag") != "" {
			t.Fatal("validator disclosed before authorization")
		}
	}
	// The same cursor and sequence after a new boot require a fresh response.
	other, err := engine.New(configured(t), engine.Defaults(), func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	c, err = New(other, "http://127.0.0.1:12344/desk", secret, "test")
	if err != nil {
		t.Fatal(err)
	}
	h.Set("If-None-Match", initial)
	if observe(zero, 200) == initial {
		t.Fatal("process identity was not changed")
	}
}

func configured(t *testing.T) *scene.World {
	t.Helper()
	w, e := scene.Compile(config.Workshop)
	if e != nil {
		t.Fatal(e)
	}
	return w
}
