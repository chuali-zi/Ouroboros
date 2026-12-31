package memcacheddecoy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func BenchmarkMemcachedReadCommand(b *testing.B) {
	frame := []byte("set client:sim-mc-c0000 0 60 36\r\nnwk_0123456789abcdefghijklmnopqrstuv\r\n")
	var rdr bytes.Reader
	br := bufio.NewReaderSize(&rdr, 4096)

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		rdr.Reset(frame)
		br.Reset(&rdr)
		cmd, n, err := ReadCommand(br)
		if err != nil || cmd.Name != "set" || len(cmd.Value) != 36 {
			b.Fatalf("ReadCommand failed: err=%v cmd=%+v", err, cmd)
		}
		sink = n
	}
	_ = sink
}

func BenchmarkMemcachedRoundTrip(b *testing.B) {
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

	reqFrame := []byte("get svc:" + cfg.World.BrandSlug() + ":config\r\n")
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
		if _, err := conn.Write(reqFrame); err != nil {
			b.Fatalf("write get: %v", err)
		}
		// Read VALUE header + JSON line + END\r\n.
		hdr, err := br.ReadSlice('\n')
		if err != nil || !bytes.HasPrefix(hdr, []byte("VALUE ")) {
			b.Fatalf("read VALUE header: hdr=%q err=%v", hdr, err)
		}
		if _, err := br.ReadSlice('\n'); err != nil {
			b.Fatalf("read VALUE payload: %v", err)
		}
		endLine, err := br.ReadSlice('\n')
		if err != nil || !bytes.Equal(endLine, []byte("END\r\n")) {
			b.Fatalf("read END: line=%q err=%v", endLine, err)
		}
		inFlight++
	}
	b.StopTimer()
	_, _ = io.WriteString(conn, "quit\r\n")
}
