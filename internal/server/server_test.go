package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

var ping = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Observed-Host", r.Host)
	w.WriteHeader(http.StatusNoContent)
})

func TestLocalOnly(t *testing.T) {
	for _, bad := range []string{"localhost:0", ":0", "0.0.0.0:0", "[::]:0", "[::ffff:127.0.0.1]:0", "[::1%zone]:0", "127.0.0.1:65536"} {
		if l, e := Local(bad); e == nil {
			l.Close()
			t.Errorf("Local accepted %q", bad)
		}
	}
	l, e := Local("127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	l.Close()
}

func TestListen(t *testing.T) {
	for _, bad := range []string{"", "localhost:0", "example.com:8080", ":-1", ":65536", ":080", "[::ffff:127.0.0.1]:0", "[::1%zone]:0"} {
		if l, e := Listen(bad); e == nil {
			l.Close()
			t.Errorf("Listen accepted %q", bad)
		}
	}
	for _, ok := range []string{"127.0.0.1:0", "0.0.0.0:0", ":0"} {
		l, e := Listen(ok)
		if e != nil {
			t.Fatalf("Listen(%q): %v", ok, e)
		}
		l.Close()
	}
}

func TestAuthority(t *testing.T) {
	const host = "127.0.0.1:9191"
	h := Wrap(host, ping)
	for _, tc := range []struct {
		method, authority, target string
		want                      int
	}{
		{"GET", host, "/control/snapshot", 204},
		{"GET", "localhost:9191", "/control/snapshot", 421},
		{"GET", "127.0.0.1:9192", "/control/snapshot", 421},
		{"GET", host, "http://" + host + "/control/snapshot", 421},
		{"CONNECT", host, host, 421},
	} {
		req := httptest.NewRequest(tc.method, tc.target, nil)
		req.Host = tc.authority
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%s %s %d, want %d", tc.method, tc.target, w.Code, tc.want)
		}
	}
}

func TestLimitedRelease(t *testing.T) {
	l, e := Local("127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	q := &limited{Listener: l, slots: make(chan struct{}, 1), stop: make(chan struct{})}
	defer q.Close()
	client, e := net.DialTimeout("tcp", l.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	srv, e := q.Accept()
	if e != nil {
		t.Fatal(e)
	}
	if len(q.slots) != 1 {
		t.Fatal("slot not reserved")
	}
	srv.Close()
	srv.Close()
	if len(q.slots) != 0 {
		t.Fatal("slot not released")
	}
	q.slots <- struct{}{}
	waiting := make(chan error, 1)
	go func() { _, err := q.Accept(); waiting <- err }()
	q.Close()
	select {
	case err := <-waiting:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("accept blocked during close")
	}
}

func TestServiceLifecycleAndAuthorityMode(t *testing.T) {
	for _, ep := range [][]Endpoint{nil, {{}}, {{Handler: ping, Connections: 99}}, {{Listener: nil, Handler: ping, Connections: 1}}} {
		if Run(context.Background(), nil, ep...) == nil {
			t.Fatal("invalid service accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	decoyL, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer decoyL.Close()
	consoleL, err := Local("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer consoleL.Close()

	endpoints := []Endpoint{
		{Listener: decoyL, Handler: ping, Connections: 4, StrictAuthority: false, WriteTimeout: 20 * time.Second},
		{Listener: consoleL, Handler: ping, Connections: 4, StrictAuthority: true},
	}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, nil, endpoints...) }()
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()

	// Decoy endpoint accepts arbitrary Host header without 421.
	req, err := http.NewRequest("GET", "http://"+decoyL.Addr().String()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "helios-ops.internal"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 204 || resp.Header.Get("X-Observed-Host") != "helios-ops.internal" {
		t.Fatalf("decoy rejected custom Host: status=%d host=%q", resp.StatusCode, resp.Header.Get("X-Observed-Host"))
	}

	// Console endpoint rejects mismatched Host with 421 and accepts exact authority.
	badReq, _ := http.NewRequest("GET", "http://"+consoleL.Addr().String()+"/", nil)
	badReq.Host = "evil.example"
	badResp, err := client.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, badResp.Body)
	badResp.Body.Close()
	if badResp.StatusCode != 421 {
		t.Fatalf("console accepted mismatched Host: status=%d", badResp.StatusCode)
	}

	okResp, err := client.Get("http://" + consoleL.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, okResp.Body)
	okResp.Body.Close()
	if okResp.StatusCode != 204 {
		t.Fatalf("console rejected valid Host: status=%d", okResp.StatusCode)
	}

	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server failed to release its listeners")
	}
}
