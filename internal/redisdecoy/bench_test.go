package redisdecoy

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

func BenchmarkRedisReadCommand(b *testing.B) {
	frame := EncodeBulkArray([]string{"AUTH", "svc-clearing", "znk_0123456789abcdefghijklmnopqrstuvwxyz"})
	var rdr bytes.Reader
	br := bufio.NewReaderSize(&rdr, 4096)

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		rdr.Reset(frame)
		br.Reset(&rdr)
		args, n, err := ReadCommand(br)
		if err != nil || len(args) != 3 {
			b.Fatalf("ReadCommand failed: err=%v len=%d", err, len(args))
		}
		sink = n
	}
	_ = sink
}

func BenchmarkRedisRoundTrip(b *testing.B) {
	cfg := DefaultConfig()
	cfg.World = compileCustomWorld(b)
	cfg.MaxCommands = MaxCommandsUpperBound
	cfg.DelayMin = 0
	cfg.DelayMax = 0

	srv := New(cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, ln)
	}()
	defer func() {
		cancel()
		<-serveErr
	}()

	pingFrame := EncodeBulkArray([]string{"PING"})
	dial := func() (net.Conn, *bufio.Reader) {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			b.Fatal(err)
		}
		return c, bufio.NewReaderSize(c, 4096)
	}

	conn, br := dial()
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	b.ReportAllocs()
	b.ResetTimer()
	inFlight := 0
	for i := 0; i < b.N; i++ {
		if inFlight >= MaxCommandsUpperBound-1 {
			_ = conn.Close()
			conn, br = dial()
			inFlight = 0
		}
		if _, err := conn.Write(pingFrame); err != nil {
			b.Fatalf("write PING: %v", err)
		}
		line, err := br.ReadSlice('\n')
		if err != nil || string(line) != "+PONG\r\n" {
			b.Fatalf("read PONG: line=%q err=%v", line, err)
		}
		inFlight++
	}
	b.StopTimer()
}
