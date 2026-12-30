package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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
	wrapped, ok := srv.(*conn)
	if !ok || wrapped.Unwrap() == nil || wrapped.Unwrap() != wrapped.Conn {
		t.Fatalf("expected *conn.Unwrap() to return underlying net.Conn, got %T", srv)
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

type testCtxKey struct{}

type taggedConn struct {
	net.Conn
	tag string
}

func (c *taggedConn) Unwrap() net.Conn { return c.Conn }

type taggedListener struct {
	net.Listener
	tag string
}

func (l *taggedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &taggedConn{Conn: c, tag: l.tag}, nil
}

func generateTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestWrapListenerAndConnContextTLSAndCompat(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Plain HTTP endpoint using WrapListener + ConnContext (verifies limited wraps BEFORE WrapListener).
	plainL, err := Local("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plainL.Close()

	var sawLimitedInner atomic.Bool
	var unwrappedServerConn atomic.Bool
	plainHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		val, _ := r.Context().Value(testCtxKey{}).(string)
		w.Header().Set("X-Conn-Tag", val)
		w.WriteHeader(http.StatusNoContent)
	})

	// 2. TLS endpoint using WrapListener (returns concrete *tls.Conn so net/http populates r.TLS).
	tlsL, err := Local("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tlsL.Close()
	cert := generateTestCert(t)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}

	var sawTLSConn atomic.Bool
	var tlsUnwrapOK atomic.Bool
	tlsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			http.Error(w, "missing r.TLS", http.StatusInternalServerError)
			return
		}
		val, _ := r.Context().Value(testCtxKey{}).(string)
		w.Header().Set("X-TLS-Ctx", val)
		w.Header().Set("X-Proto", r.Proto)
		w.WriteHeader(http.StatusNoContent)
	})

	// 3. Legacy backward-compatible endpoint with nil WrapListener and nil ConnContext.
	compatL, err := Local("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer compatL.Close()

	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, nil,
			Endpoint{
				Listener:    plainL,
				Handler:     plainHandler,
				Connections: 4,
				WrapListener: func(inner net.Listener) net.Listener {
					if _, ok := inner.(*limited); ok {
						sawLimitedInner.Store(true)
					}
					return &taggedListener{Listener: inner, tag: "wrapped-plain"}
				},
				ConnContext: func(cctx context.Context, c net.Conn) context.Context {
					if tc, ok := c.(*taggedConn); ok {
						if sc, ok := tc.Unwrap().(*conn); ok && sc.Unwrap() != nil {
							unwrappedServerConn.Store(true)
						}
						return context.WithValue(cctx, testCtxKey{}, tc.tag)
					}
					return cctx
				},
			},
			Endpoint{
				Listener:    tlsL,
				Handler:     tlsHandler,
				Connections: 4,
				WrapListener: func(inner net.Listener) net.Listener {
					return tls.NewListener(inner, tlsCfg)
				},
				ConnContext: func(cctx context.Context, c net.Conn) context.Context {
					if tc, ok := c.(*tls.Conn); ok {
						sawTLSConn.Store(true)
						if sc, ok := tc.NetConn().(*conn); ok && sc.Unwrap() != nil {
							tlsUnwrapOK.Store(true)
						}
						return context.WithValue(cctx, testCtxKey{}, "tls-ok")
					}
					return cctx
				},
			},
			Endpoint{
				Listener:    compatL,
				Handler:     ping,
				Connections: 4,
			},
		)
	}()

	plainClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
	defer plainClient.CloseIdleConnections()

	resp, err := plainClient.Get("http://" + plainL.Addr().String() + "/")
	if err != nil {
		t.Fatalf("plain wrapped request: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 204 || resp.Header.Get("X-Conn-Tag") != "wrapped-plain" {
		t.Fatalf("unexpected plain response: status=%d tag=%q", resp.StatusCode, resp.Header.Get("X-Conn-Tag"))
	}
	if !sawLimitedInner.Load() || !unwrappedServerConn.Load() {
		t.Fatalf("expected WrapListener to wrap *limited and conn.Unwrap to work: limited=%v unwrap=%v", sawLimitedInner.Load(), unwrappedServerConn.Load())
	}

	tlsClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: true,
		},
	}
	defer tlsClient.CloseIdleConnections()

	tResp, err := tlsClient.Get("https://" + tlsL.Addr().String() + "/")
	if err != nil {
		t.Fatalf("tls wrapped request: %v", err)
	}
	io.Copy(io.Discard, tResp.Body)
	tResp.Body.Close()
	if tResp.StatusCode != 204 || tResp.Header.Get("X-TLS-Ctx") != "tls-ok" {
		t.Fatalf("unexpected TLS response: status=%d ctx=%q proto=%q", tResp.StatusCode, tResp.Header.Get("X-TLS-Ctx"), tResp.Header.Get("X-Proto"))
	}
	if !sawTLSConn.Load() || !tlsUnwrapOK.Load() {
		t.Fatalf("expected concrete *tls.Conn wrapping *server.conn: tls=%v unwrap=%v", sawTLSConn.Load(), tlsUnwrapOK.Load())
	}

	cResp, err := plainClient.Get("http://" + compatL.Addr().String() + "/")
	if err != nil {
		t.Fatalf("compat request: %v", err)
	}
	io.Copy(io.Discard, cResp.Body)
	cResp.Body.Close()
	if cResp.StatusCode != 204 {
		t.Fatalf("compat status=%d, want 204", cResp.StatusCode)
	}

	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server failed to shut down")
	}
}

