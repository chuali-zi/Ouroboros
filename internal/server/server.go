// Package server provides the loopback-only network boundary. The public
// handler and observer never share a router or a listener.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

func Local(addr string) (net.Listener, error) {
	a, e := netip.ParseAddrPort(addr)
	if e != nil || !a.Addr().IsLoopback() || a.Addr().Zone() != "" || a.Addr().Is4In6() {
		return nil, fmt.Errorf("expected a numeric loopback address and port, got %q", addr)
	}
	return net.Listen("tcp", a.String())
}

type limited struct {
	net.Listener
	slots chan struct{}
	stop  chan struct{}
	once  sync.Once
}
type conn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.done)
	return err
}
func (l *limited) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.stop:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &conn{Conn: c, done: func() { <-l.slots }}, nil
}
func (l *limited) Close() error {
	l.once.Do(func() { close(l.stop) })
	return l.Listener.Close()
}

// Wrap rejects mismatched Host values, including when an unrelated DNS
// name resolves to the loopback interface.
func Wrap(authority string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Host, authority) || r.URL.IsAbs() || r.Method == "CONNECT" {
			http.Error(w, "invalid authority", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type Endpoint struct {
	Listener    net.Listener
	Handler     http.Handler
	Connections int
}

func Run(ctx context.Context, clean func(), endpoints ...Endpoint) error {
	if len(endpoints) < 1 {
		return errors.New("no listeners")
	}
	for _, ep := range endpoints {
		if ep.Listener == nil || ep.Handler == nil || ep.Connections < 1 || ep.Connections > 512 {
			return errors.New("invalid endpoint")
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, len(endpoints))
	servers := make([]*http.Server, 0, len(endpoints))
	for _, ep := range endpoints {
		listener := &limited{Listener: ep.Listener, slots: make(chan struct{}, ep.Connections), stop: make(chan struct{})}
		srv := &http.Server{Handler: Wrap(ep.Listener.Addr().String(), ep.Handler), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8 << 10, ErrorLog: log.New(io.Discard, "", 0)}
		servers = append(servers, srv)
		go func() {
			if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs <- err
				cancel()
			}
		}()
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if clean != nil {
				clean()
			}
		case <-ctx.Done():
			drain, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			var first error
			for _, srv := range servers {
				if e := srv.Shutdown(drain); e != nil {
					_ = srv.Close()
					if first == nil {
						first = e
					}
				}
			}
			select {
			case e := <-errs:
				return e
			default:
				return first
			}
		}
	}
}
