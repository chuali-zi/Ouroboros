package tlsfp

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

type sliceReplayConn struct {
	data  []byte
	off   int
	chunk int
}

func (c *sliceReplayConn) Read(p []byte) (int, error) {
	if c.off >= len(c.data) {
		return 0, io.EOF
	}
	rem := c.data[c.off:]
	if c.chunk > 0 && len(rem) > c.chunk {
		rem = rem[:c.chunk]
	}
	n := copy(p, rem)
	c.off += n
	return n, nil
}

func (c *sliceReplayConn) Write(p []byte) (int, error)        { return len(p), nil }
func (c *sliceReplayConn) Close() error                       { return nil }
func (c *sliceReplayConn) LocalAddr() net.Addr                { return nil }
func (c *sliceReplayConn) RemoteAddr() net.Addr               { return nil }
func (c *sliceReplayConn) SetDeadline(t time.Time) error      { return nil }
func (c *sliceReplayConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *sliceReplayConn) SetWriteDeadline(t time.Time) error { return nil }

func captureGoClientHelloSeed() []byte {
	s, c := net.Pipe()
	defer s.Close()
	defer c.Close()

	go func() {
		tc := tls.Client(c, &tls.Config{
			ServerName:         "seed.example.test",
			NextProtos:         []string{"h2", "http/1.1"},
			InsecureSkipVerify: true,
		})
		_ = tc.Handshake()
		_ = tc.Close()
	}()

	_ = s.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4096)
	n, _ := s.Read(buf)
	_ = s.Close()
	return buf[:n]
}

// FuzzTLSClientHelloJA4 is Fuzz target #19, fuzzing both ParseClientHello and
// the prefixConn lossless peek/replay state machine.
func FuzzTLSClientHelloJA4(f *testing.F) {
	if goHello := captureGoClientHelloSeed(); len(goHello) > 0 {
		f.Add(goHello)
	}
	f.Add(buildSyntheticClientHello(0x0303,
		[]uint16{0x0a0a, 0x1301, 0x1302, 0xc02f},
		[]syntheticExt{
			buildSNIExt(0x00, "fuzz.internal"),
			buildALPNExt([]byte("h2"), []byte("http/1.1")),
			buildSupportedVersionsExt(0x1a1a, 0x0304, 0x0303),
			buildSigAlgsExt(0x0403, 0x0804, 0x0401),
		},
	))
	f.Add(buildSyntheticClientHello(0x0303, []uint16{0x002f}, nil))
	f.Add(buildSyntheticClientHello(0x0303, []uint16{0x0a0a}, []syntheticExt{
		buildSNIExt(0x00, "127.0.0.1"),
		buildALPNExt([]byte{0xab, 0xcd}),
	}))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x00})
	f.Add([]byte{0x16, 0x03, 0x01, 0xff, 0xff, 0x01})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		info, err := ParseClientHello(data)
		if err == nil {
			if !ValidJA4(info.JA4) {
				t.Fatalf("ParseClientHello returned invalid JA4 %q for len=%d", info.JA4, len(data))
			}
			if info.CipherCount < 0 || info.ExtCount < 0 {
				t.Fatalf("negative counts: %+v", info)
			}
			info2, err2 := ParseClientHello(data)
			if err2 != nil || info2 != info {
				t.Fatalf("non-deterministic ParseClientHello: first=%+v second=(%+v,%v)", info, info2, err2)
			}
		}

		// Verify prefixConn replays arbitrary inputs byte-for-byte without panicking.
		if len(data) <= MaxClientHelloBytes+64 {
			pc := newPrefixConn(&sliceReplayConn{data: data, chunk: 7}, 0)
			replayed, readErr := io.ReadAll(pc)
			if readErr != nil {
				t.Fatalf("prefixConn replay error: %v", readErr)
			}
			if !bytes.Equal(replayed, data) {
				t.Fatalf("prefixConn corrupted wire bytes: got len=%d want len=%d", len(replayed), len(data))
			}
			if peeked := pc.JA4(); peeked.JA4 != "" && !ValidJA4(peeked.JA4) {
				t.Fatalf("prefixConn recorded invalid JA4 %q", peeked.JA4)
			}
		}
	})
}
