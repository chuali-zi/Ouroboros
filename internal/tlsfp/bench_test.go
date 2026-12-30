package tlsfp

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"testing"
)

func BenchmarkTLSParseClientHelloJA4(b *testing.B) {
	record := buildSyntheticClientHello(0x0303,
		[]uint16{
			0x0a0a, 0x1301, 0x1302, 0x1303,
			0xc02b, 0xc02f, 0xc02c, 0xc030,
			0xcca9, 0xcca8, 0xc013, 0xc014,
			0x009c, 0x009d, 0x002f, 0x0035,
		},
		[]syntheticExt{
			{typ: 0x2a2a, data: []byte{0x00}},
			buildSNIExt(0x00, "api.internal.example"),
			{typ: 0x0017},
			{typ: 0xff01, data: []byte{0x00}},
			{typ: 0x000a, data: []byte{0x00, 0x02, 0x00, 0x1d}},
			{typ: 0x000b, data: []byte{0x01, 0x00}},
			{typ: 0x0023},
			buildALPNExt([]byte("h2"), []byte("http/1.1")),
			buildSigAlgsExt(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601),
			buildSupportedVersionsExt(0x6a6a, 0x0304, 0x0303),
			{typ: 0x002d, data: []byte{0x01, 0x01}},
			{typ: 0x0033, data: []byte{0x00, 0x00}},
		},
	)

	b.ReportAllocs()
	b.ResetTimer()
	var sink string
	for i := 0; i < b.N; i++ {
		info, err := ParseClientHello(record)
		if err != nil {
			b.Fatalf("ParseClientHello: %v", err)
		}
		sink = info.JA4
	}
	_ = sink
}

func BenchmarkTLSListenerRoundTrip(b *testing.B) {
	cert, err := GenerateEphemeralCert("localhost", nil)
	if err != nil {
		b.Fatalf("GenerateEphemeralCert: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("net.Listen: %v", err)
	}
	tlsLn := WrapListener(rawLn, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer tlsLn.Close()

	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				_, _ = ConnInfo(tc)
				var req [1]byte
				if _, err := io.ReadFull(tc, req[:]); err != nil {
					return
				}
				_, _ = tc.Write(req[:])
			}(c)
		}
	}()

	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	clientCfg := &tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
		NextProtos: []string{"h2", "http/1.1"},
	}
	addr := rawLn.Addr().String()

	b.ReportAllocs()
	b.ResetTimer()
	var buf [1]byte
	for i := 0; i < b.N; i++ {
		cc, err := tls.Dial("tcp", addr, clientCfg)
		if err != nil {
			b.Fatalf("tls.Dial: %v", err)
		}
		if _, err := cc.Write([]byte{'x'}); err != nil {
			_ = cc.Close()
			b.Fatalf("write: %v", err)
		}
		if _, err := io.ReadFull(cc, buf[:]); err != nil {
			_ = cc.Close()
			b.Fatalf("read: %v", err)
		}
		_ = cc.Close()
	}
}
