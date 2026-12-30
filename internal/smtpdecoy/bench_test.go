package smtpdecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"testing"
	"time"
)

func BenchmarkSMTPReadLine(b *testing.B) {
	frame := []byte("AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00svc-clearing\x00znk_0123456789abcdefghijklmnopqrstuvwxyz")) + "\r\n")
	var rdr bytes.Reader
	br := bufio.NewReaderSize(&rdr, 4096)

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		rdr.Reset(frame)
		br.Reset(&rdr)
		line, n, err := ReadLine(br)
		if err != nil {
			b.Fatalf("ReadLine failed: %v", err)
		}
		verb, _ := ParseCommand(line)
		if verb != "AUTH" {
			b.Fatalf("unexpected verb %q", verb)
		}
		sink = n
	}
	_ = sink
}

func BenchmarkSMTPRoundTrip(b *testing.B) {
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

	noopFrame := []byte("NOOP\r\n")
	dial := func() (net.Conn, *bufio.Reader) {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			b.Fatal(err)
		}
		br := bufio.NewReaderSize(c, 4096)
		// Consume initial 220 ESMTP banner.
		line, err := br.ReadSlice('\n')
		if err != nil || len(line) < 4 || string(line[:4]) != "220 " {
			_ = c.Close()
			b.Fatalf("read banner: line=%q err=%v", line, err)
		}
		return c, br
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
		if _, err := conn.Write(noopFrame); err != nil {
			b.Fatalf("write NOOP: %v", err)
		}
		line, err := br.ReadSlice('\n')
		if err != nil || string(line) != "250 2.0.0 Ok\r\n" {
			b.Fatalf("read NOOP reply: line=%q err=%v", line, err)
		}
		inFlight++
	}
	b.StopTimer()
}
