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

var ping = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })

func TestLocalOnly(t *testing.T) {
	for _, bad := range []string{"localhost:0", ":0", "0.0.0.0:0", "[::]:0", "[::ffff:127.0.0.1]:0", "[::1%zone]:0", "127.0.0.1:65536"} {
		if l, e := Local(bad); e == nil {
			l.Close()
			t.Errorf("accepted %q", bad)
		}
	}
	l, e := Local("127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	l.Close()
}
func TestAuthority(t *testing.T) {
	const host = "127.0.0.1:9191"
	h := Wrap(host, ping)
	for _, tc := range []struct {
		method, authority, target string
		want                      int
	}{
		{"GET", host, "/desk", 204}, {"GET", "localhost:9191", "/desk", 421}, {"GET", "127.0.0.1:9192", "/desk", 421}, {"GET", host, "http://" + host + "/desk", 421}, {"CONNECT", host, host, 421},
	} {
		req := httptest.NewRequest(tc.method, tc.target, nil)
		req.Host = tc.authority
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%s %s %d", tc.method, tc.target, w.Code)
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
	server, e := q.Accept()
	if e != nil {
		t.Fatal(e)
	}
	if len(q.slots) != 1 {
		t.Fatal("slot not reserved")
	}
	server.Close()
	server.Close()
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
func TestServiceLifecycle(t *testing.T) {
	for _, ep := range [][]Endpoint{nil, {{}}, {{Handler: ping, Connections: 99}}} {
		if Run(context.Background(), nil, ep...) == nil {
			t.Fatal("invalid service accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var endpoints []Endpoint
	for i := 0; i < 2; i++ {
		l, err := Local("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		endpoints = append(endpoints, Endpoint{l, ping, 1})
	}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, nil, endpoints...) }()
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	for _, ep := range endpoints {
		resp, err := client.Get("http://" + ep.Listener.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 204 {
			t.Fatal(resp.StatusCode)
		}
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
