package tlsfp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type syntheticExt struct {
	typ  uint16
	data []byte
}

func buildSNIExt(nameType byte, host string) syntheticExt {
	entryLen := 1 + 2 + len(host)
	buf := make([]byte, 2+entryLen)
	binary.BigEndian.PutUint16(buf[0:2], uint16(entryLen))
	buf[2] = nameType
	binary.BigEndian.PutUint16(buf[3:5], uint16(len(host)))
	copy(buf[5:], host)
	return syntheticExt{typ: extTypeSNI, data: buf}
}

func buildALPNExt(protos ...[]byte) syntheticExt {
	var list []byte
	for _, p := range protos {
		list = append(list, byte(len(p)))
		list = append(list, p...)
	}
	buf := make([]byte, 2+len(list))
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(list)))
	copy(buf[2:], list)
	return syntheticExt{typ: extTypeALPN, data: buf}
}

func buildSupportedVersionsExt(versions ...uint16) syntheticExt {
	buf := make([]byte, 1+2*len(versions))
	buf[0] = byte(2 * len(versions))
	for i, v := range versions {
		binary.BigEndian.PutUint16(buf[1+2*i:3+2*i], v)
	}
	return syntheticExt{typ: extTypeSupportedVersions, data: buf}
}

func buildSigAlgsExt(algs ...uint16) syntheticExt {
	buf := make([]byte, 2+2*len(algs))
	binary.BigEndian.PutUint16(buf[0:2], uint16(2*len(algs)))
	for i, a := range algs {
		binary.BigEndian.PutUint16(buf[2+2*i:4+2*i], a)
	}
	return syntheticExt{typ: extTypeSignatureAlgs, data: buf}
}

func buildSyntheticClientHello(legacyVer uint16, ciphers []uint16, exts []syntheticExt) []byte {
	var body bytes.Buffer
	var u16 [2]byte

	binary.BigEndian.PutUint16(u16[:], legacyVer)
	body.Write(u16[:])

	var rnd [32]byte
	for i := range rnd {
		rnd[i] = byte(i + 1)
	}
	body.Write(rnd[:])

	// 32-byte session id
	body.WriteByte(32)
	body.Write(rnd[:])

	// cipher suites
	binary.BigEndian.PutUint16(u16[:], uint16(2*len(ciphers)))
	body.Write(u16[:])
	for _, cs := range ciphers {
		binary.BigEndian.PutUint16(u16[:], cs)
		body.Write(u16[:])
	}

	// compression methods: 1 byte (null)
	body.WriteByte(1)
	body.WriteByte(0)

	if exts != nil {
		var extBytes bytes.Buffer
		for _, ext := range exts {
			binary.BigEndian.PutUint16(u16[:], ext.typ)
			extBytes.Write(u16[:])
			binary.BigEndian.PutUint16(u16[:], uint16(len(ext.data)))
			extBytes.Write(u16[:])
			extBytes.Write(ext.data)
		}
		binary.BigEndian.PutUint16(u16[:], uint16(extBytes.Len()))
		body.Write(u16[:])
		body.Write(extBytes.Bytes())
	}

	hsLen := body.Len()
	hs := make([]byte, 4+hsLen)
	hs[0] = handshakeTypeClientHello
	hs[1] = byte(hsLen >> 16)
	hs[2] = byte(hsLen >> 8)
	hs[3] = byte(hsLen)
	copy(hs[4:], body.Bytes())

	rec := make([]byte, 5+len(hs))
	rec[0] = recordTypeHandshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func sha256Prefix12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func TestParseClientHelloReferenceVectors(t *testing.T) {
	ciphers := []uint16{
		0x0a0a, // GREASE
		0x1301, 0x1302, 0x1303,
		0xc02b, 0xc02f, 0xc02c, 0xc030,
		0xcca9, 0xcca8, 0xc013, 0xc014,
		0x009c, 0x009d, 0x002f, 0x0035,
	}
	exts := []syntheticExt{
		{typ: 0x2a2a, data: []byte{0x00}}, // GREASE ext
		buildSNIExt(0x00, "api.example.com"),
		{typ: 0x0017},
		{typ: 0xff01, data: []byte{0x00}},
		{typ: 0x000a, data: []byte{0x00, 0x02, 0x00, 0x1d}},
		{typ: 0x000b, data: []byte{0x01, 0x00}},
		{typ: 0x0023},
		buildALPNExt([]byte("h2"), []byte("http/1.1")),
		{typ: 0x0005, data: []byte{0x01, 0x00, 0x00, 0x00, 0x00}},
		buildSigAlgsExt(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x9a9a), // includes GREASE
		{typ: 0x0012},
		{typ: 0x0033, data: []byte{0x00, 0x00}},
		{typ: 0x002d, data: []byte{0x01, 0x01}},
		buildSupportedVersionsExt(0x6a6a, 0x0304, 0x0303),
		{typ: 0x001b, data: []byte{0x02, 0x00, 0x02}},
		{typ: 0x4469, data: []byte{0x00, 0x00}},
		{typ: 0x0015, data: []byte{0x00}},
		{typ: 0xfafa, data: []byte{0x00}}, // GREASE ext
	}

	raw := buildSyntheticClientHello(0x0303, ciphers, exts)
	info, err := ParseClientHello(raw)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}

	wantB := sha256Prefix12("002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9")
	wantC := sha256Prefix12("0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601")
	wantJA4 := "t13d1516h2_" + wantB + "_" + wantC

	if info.JA4 != wantJA4 {
		t.Fatalf("JA4 mismatch:\n got: %s\nwant: %s", info.JA4, wantJA4)
	}
	if !ValidJA4(info.JA4) {
		t.Fatalf("ValidJA4(%q) = false", info.JA4)
	}
	if info.SNI != "api.example.com" || info.TLSVersion != "13" || info.ALPN != "h2" {
		t.Fatalf("unexpected metadata: %+v", info)
	}
	if info.CipherCount != 15 || info.ExtCount != 16 {
		t.Fatalf("unexpected counts: ciphers=%d exts=%d", info.CipherCount, info.ExtCount)
	}

	// Reordering ciphers and extensions must produce the exact same JA4.
	reorderedCiphers := []uint16{
		0x0035, 0x002f, 0x009d, 0x009c, 0xc014, 0xc013, 0xcca8, 0xcca9,
		0xc030, 0xc02c, 0xc02f, 0xc02b, 0x1303, 0x1302, 0x1301, 0xbaba,
	}
	reorderedExts := make([]syntheticExt, len(exts))
	for i := range exts {
		reorderedExts[i] = exts[len(exts)-1-i]
	}
	info2, err := ParseClientHello(buildSyntheticClientHello(0x0303, reorderedCiphers, reorderedExts))
	if err != nil {
		t.Fatalf("reordered ParseClientHello failed: %v", err)
	}
	if info2.JA4 != info.JA4 {
		t.Fatalf("JA4 not invariant to cipher/ext order: got %s want %s", info2.JA4, info.JA4)
	}

	// Reordering signature_algorithms MUST change JA4_c (wire order preserved).
	swappedSigExts := append([]syntheticExt(nil), exts...)
	for i := range swappedSigExts {
		if swappedSigExts[i].typ == extTypeSignatureAlgs {
			swappedSigExts[i] = buildSigAlgsExt(0x0601, 0x0806, 0x0501, 0x0805, 0x0503, 0x0401, 0x0804, 0x0403)
		}
	}
	info3, err := ParseClientHello(buildSyntheticClientHello(0x0303, ciphers, swappedSigExts))
	if err != nil {
		t.Fatalf("swapped sigs ParseClientHello failed: %v", err)
	}
	if info3.JA4 == info.JA4 {
		t.Fatalf("expected JA4_c to change when signature_algorithms wire order changes")
	}
	if info3.JA4[:24] != info.JA4[:24] {
		t.Fatalf("expected JA4_a and JA4_b to remain identical: %s vs %s", info3.JA4, info.JA4)
	}
}

func TestParseClientHelloEdgeCases(t *testing.T) {
	t.Run("legacy_versions_no_extensions", func(t *testing.T) {
		cases := []struct {
			ver  uint16
			want string
		}{
			{0x0304, "13"},
			{0x0303, "12"},
			{0x0302, "11"},
			{0x0301, "10"},
			{0x0300, "s3"},
			{0x0002, "s2"},
			{0x0399, "00"},
		}
		for _, tc := range cases {
			raw := buildSyntheticClientHello(tc.ver, []uint16{0xc02f}, nil)
			info, err := ParseClientHello(raw)
			if err != nil {
				t.Fatalf("ver=0x%04x failed: %v", tc.ver, err)
			}
			wantJA4 := "t" + tc.want + "i010000_" + sha256Prefix12("c02f") + "_" + emptyHash12
			if info.JA4 != wantJA4 || info.TLSVersion != tc.want {
				t.Fatalf("ver=0x%04x got (%q,%q) want (%q,%q)", tc.ver, info.JA4, info.TLSVersion, wantJA4, tc.want)
			}
		}
	})

	t.Run("ip_sni_and_non_host_type_classified_as_i", func(t *testing.T) {
		for _, ext := range []syntheticExt{
			buildSNIExt(0x00, "127.0.0.1"),
			buildSNIExt(0x00, "2001:db8::1"),
			buildSNIExt(0x00, "[::1]"),
			buildSNIExt(0x01, "not-a-host-type.example"),
		} {
			raw := buildSyntheticClientHello(0x0303, []uint16{0x002f}, []syntheticExt{ext})
			info, err := ParseClientHello(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if info.JA4[3] != 'i' {
				t.Fatalf("expected 'i' for SNI %q, got JA4=%s", info.SNI, info.JA4)
			}
		}
	})

	t.Run("alpn_formatting_rules", func(t *testing.T) {
		cases := []struct {
			proto []byte
			want  string
		}{
			{[]byte("http/1.1"), "h1"},
			{[]byte("h2"), "h2"},
			{[]byte("x"), "xx"},
			{[]byte{0xab, 0xcd}, "ad"},
			{[]byte("h2!"), "61"},
			{[]byte{0x0a, 0x0a}, "0a"},
		}
		for _, tc := range cases {
			raw := buildSyntheticClientHello(0x0303, []uint16{0x1301}, []syntheticExt{
				buildALPNExt(tc.proto),
			})
			info, err := ParseClientHello(raw)
			if err != nil {
				t.Fatalf("proto=%x failed: %v", tc.proto, err)
			}
			if info.JA4[8:10] != tc.want {
				t.Fatalf("proto=%x got ALPN code %q want %q (JA4=%s)", tc.proto, info.JA4[8:10], tc.want, info.JA4)
			}
			if !ValidJA4(info.JA4) {
				t.Fatalf("ValidJA4(%q) = false", info.JA4)
			}
		}
	})

	t.Run("all_grease_ciphers_and_only_sni_alpn_exts", func(t *testing.T) {
		raw := buildSyntheticClientHello(0x0303, []uint16{0x0a0a, 0xfafa}, []syntheticExt{
			buildSNIExt(0x00, "example.org"),
			buildALPNExt([]byte("h2")),
		})
		info, err := ParseClientHello(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := "t12d0002h2_000000000000_000000000000"
		if info.JA4 != want {
			t.Fatalf("got %s want %s", info.JA4, want)
		}
		if info.CipherCount != 0 || info.ExtCount != 2 {
			t.Fatalf("unexpected counts: %+v", info)
		}
	})

	t.Run("exts_without_sig_algs_no_trailing_underscore", func(t *testing.T) {
		raw := buildSyntheticClientHello(0x0303, []uint16{0x002f}, []syntheticExt{
			{typ: 0x0017},
			{typ: 0x000b, data: []byte{0x01, 0x00}},
		})
		info, err := ParseClientHello(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantC := sha256Prefix12("000b,0017")
		if info.JA4[24:] != wantC {
			t.Fatalf("JA4_c got %s want %s", info.JA4[24:], wantC)
		}
	})

	t.Run("clamp_counts_at_99", func(t *testing.T) {
		ciphers := make([]uint16, 105)
		for i := range ciphers {
			ciphers[i] = uint16(0x0100 + i)
		}
		exts := make([]syntheticExt, 104)
		for i := range exts {
			exts[i] = syntheticExt{typ: uint16(0x1000 + i)}
		}
		raw := buildSyntheticClientHello(0x0303, ciphers, exts)
		info, err := ParseClientHello(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if info.JA4[4:8] != "9999" {
			t.Fatalf("expected clamped 9999 in JA4, got %s", info.JA4)
		}
		if info.CipherCount != 105 || info.ExtCount != 104 {
			t.Fatalf("expected exact counts 105/104, got %d/%d", info.CipherCount, info.ExtCount)
		}
	})

	t.Run("supported_versions_ignores_grease_and_unknown_drafts", func(t *testing.T) {
		raw := buildSyntheticClientHello(0x0303, []uint16{0x1301}, []syntheticExt{
			buildSupportedVersionsExt(0x0a0a, 0x7f1c, 0x0304, 0x0303),
		})
		info, err := ParseClientHello(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if info.TLSVersion != "13" {
			t.Fatalf("expected TLSVersion 13, got %q", info.TLSVersion)
		}

		rawUnknown := buildSyntheticClientHello(0x0303, []uint16{0x1301}, []syntheticExt{
			buildSupportedVersionsExt(0x0a0a, 0x7f1c),
		})
		infoUnknown, err := ParseClientHello(rawUnknown)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if infoUnknown.TLSVersion != "00" {
			t.Fatalf("expected TLSVersion 00 for unknown non-GREASE supported_versions, got %q", infoUnknown.TLSVersion)
		}
	})

	t.Run("malformed_inputs_rejected", func(t *testing.T) {
		oversized := make([]byte, MaxClientHelloBytes+1)
		oversized[0] = recordTypeHandshake

		valid := buildSyntheticClientHello(0x0303, []uint16{0x1301}, nil)
		wrongType := append([]byte(nil), valid...)
		wrongType[0] = 0x17
		wrongHS := append([]byte(nil), valid...)
		wrongHS[5] = 0x02

		badInputs := [][]byte{
			nil,
			{},
			{0x16, 0x03, 0x01},
			oversized,
			wrongType,
			wrongHS,
			valid[:len(valid)-1],
			{0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00},
		}
		for i, in := range badInputs {
			if _, err := ParseClientHello(in); err == nil {
				t.Fatalf("case %d: expected error for malformed input len=%d", i, len(in))
			}
		}
	})
}

func TestValidJA4(t *testing.T) {
	good := []string{
		"t13d1516h2_8daaf6152771_e5627efa2ab1",
		"t12i000000_000000000000_000000000000",
		"q13d0405h3_0123456789ab_cdef01234567",
		"ds3d9999H1_abcdef012345_6789abcdef01",
		"t11i010200_aabbccddeeff_112233445566",
		"t10d0203h1_001122334455_66778899aabb",
		"ts2i010000_1234567890ab_000000000000",
		"t00i010000_1234567890ab_000000000000",
	}
	for _, s := range good {
		if !ValidJA4(s) {
			t.Fatalf("expected ValidJA4(%q) = true", s)
		}
	}

	bad := []string{
		"",
		"t13d1516h2_8daaf6152771_e5627efa2ab",   // 35 bytes
		"t13d1516h2_8daaf6152771_e5627efa2ab11", // 37 bytes
		"x13d1516h2_8daaf6152771_e5627efa2ab1",  // invalid proto
		"t14d1516h2_8daaf6152771_e5627efa2ab1",  // invalid version
		"t13x1516h2_8daaf6152771_e5627efa2ab1",  // invalid sni
		"t13da516h2_8daaf6152771_e5627efa2ab1",  // non-digit cipher count
		"t13d15a6h2_8daaf6152771_e5627efa2ab1",  // non-digit ext count
		"t13d1516h!_8daaf6152771_e5627efa2ab1",  // non-alnum ALPN
		"t13d1516h2-8daaf6152771_e5627efa2ab1",  // bad sep 1
		"t13d1516h2_8daaf6152771-e5627efa2ab1",  // bad sep 2
		"t13d1516h2_8DAAF6152771_e5627efa2ab1",  // uppercase hex in JA4_b
		"t13d1516h2_8daaf6152771_e5627efa2abG",  // non-hex in JA4_c
	}
	for _, s := range bad {
		if ValidJA4(s) {
			t.Fatalf("expected ValidJA4(%q) = false", s)
		}
	}
}

func TestWrapListenerHTTP1AndHTTP2AndTLS(t *testing.T) {
	if WrapListener(nil, nil) != nil {
		t.Fatal("expected WrapListener(nil, nil) == nil")
	}

	cert, err := GenerateEphemeralCert("localhost", []string{"decoy.local"})
	if err != nil {
		t.Fatalf("GenerateEphemeralCert: %v", err)
	}

	origCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	tlsLn := WrapListener(rawLn, origCfg)
	defer tlsLn.Close()

	if tlsLn.Addr().String() != rawLn.Addr().String() {
		t.Fatalf("tlsLn.Addr()=%q want %q", tlsLn.Addr().String(), rawLn.Addr().String())
	}
	if nilCfgLn := WrapListener(rawLn, nil); nilCfgLn == nil {
		t.Fatal("expected WrapListener(rawLn, nil) != nil")
	}

	// Caller's tls.Config must not be mutated.
	if origCfg.MinVersion != 0 || len(origCfg.NextProtos) != 0 {
		t.Fatalf("WrapListener mutated caller tls.Config: MinVersion=%d NextProtos=%v", origCfg.MinVersion, origCfg.NextProtos)
	}

	type observed struct {
		proto  string
		hasTLS bool
		alpn   string
		sni    string
		info   Info
		ok     bool
		ja4Ctx string
	}
	obsCh := make(chan observed, 16)

	srv := &http.Server{
		ConnContext: ConnContext,
		ErrorLog:    log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info, ok := FromContext(r.Context())
			var alpn, sni string
			if r.TLS != nil {
				alpn = r.TLS.NegotiatedProtocol
				sni = r.TLS.ServerName
			}
			obsCh <- observed{
				proto:  r.Proto,
				hasTLS: r.TLS != nil,
				alpn:   alpn,
				sni:    sni,
				info:   info,
				ok:     ok,
				ja4Ctx: JA4FromContext(r.Context()),
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(info.JA4))
		}),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)

	// 1. Real HTTP/1.1 over TLS.
	tr1 := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			ServerName: "localhost",
			NextProtos: []string{"http/1.1"},
		},
		TLSNextProto: make(map[string]func(string, *tls.Conn) http.RoundTripper),
	}
	defer tr1.CloseIdleConnections()
	c1 := &http.Client{Transport: tr1, Timeout: 5 * time.Second}
	resp1, err := c1.Get("https://" + rawLn.Addr().String() + "/h1")
	if err != nil {
		t.Fatalf("HTTP/1.1 GET failed: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()

	obs1 := <-obsCh
	if obs1.proto != "HTTP/1.1" || !obs1.hasTLS {
		t.Fatalf("HTTP/1.1 unexpected proto=%q hasTLS=%v", obs1.proto, obs1.hasTLS)
	}
	if !obs1.ok || !ValidJA4(obs1.info.JA4) || obs1.ja4Ctx != obs1.info.JA4 || string(body1) != obs1.info.JA4 {
		t.Fatalf("HTTP/1.1 invalid JA4 extraction: obs=%+v body=%q", obs1, string(body1))
	}
	if obs1.info.SNI != "localhost" || obs1.info.ALPN != "http/1.1" || obs1.info.JA4[8:10] != "h1" {
		t.Fatalf("HTTP/1.1 unexpected JA4 info: %+v", obs1.info)
	}

	// 2. Real HTTP/2 (h2) over TLS with concurrent multiplexed streams under -race.
	tr2 := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			ServerName: "localhost",
		},
		ForceAttemptHTTP2: true,
	}
	defer tr2.CloseIdleConnections()
	c2 := &http.Client{Transport: tr2, Timeout: 5 * time.Second}

	const h2Streams = 6
	var wg sync.WaitGroup
	wg.Add(h2Streams)
	h2Bodies := make([]string, h2Streams)
	for i := 0; i < h2Streams; i++ {
		go func(idx int) {
			defer wg.Done()
			resp, err := c2.Get("https://" + rawLn.Addr().String() + "/h2")
			if err != nil {
				t.Errorf("HTTP/2 GET #%d failed: %v", idx, err)
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			h2Bodies[idx] = string(b)
		}(i)
	}
	wg.Wait()

	var firstH2JA4 string
	for i := 0; i < h2Streams; i++ {
		obs := <-obsCh
		if obs.proto != "HTTP/2.0" || !obs.hasTLS || obs.alpn != "h2" {
			t.Fatalf("HTTP/2 stream #%d unexpected proto=%q hasTLS=%v alpn=%q", i, obs.proto, obs.hasTLS, obs.alpn)
		}
		if !obs.ok || !ValidJA4(obs.info.JA4) || obs.info.ALPN != "h2" || obs.info.JA4[8:10] != "h2" || obs.info.SNI != "localhost" {
			t.Fatalf("HTTP/2 stream #%d invalid JA4: %+v", i, obs)
		}
		if firstH2JA4 == "" {
			firstH2JA4 = obs.info.JA4
		} else if obs.info.JA4 != firstH2JA4 {
			t.Fatalf("HTTP/2 streams disagreed on JA4: %s vs %s", obs.info.JA4, firstH2JA4)
		}
	}
	for i, b := range h2Bodies {
		if b != firstH2JA4 {
			t.Fatalf("HTTP/2 response #%d body=%q want %q", i, b, firstH2JA4)
		}
	}
}

func TestConcreteTLSConnAndRawTLSDial(t *testing.T) {
	cert, err := GenerateEphemeralCert("localhost", nil)
	if err != nil {
		t.Fatalf("GenerateEphemeralCert: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	tlsLn := WrapListener(rawLn, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer tlsLn.Close()

	done := make(chan Info, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, err := tlsLn.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()

		// Must be concrete *tls.Conn.
		tc, ok := conn.(*tls.Conn)
		if !ok {
			errCh <- errors.New("Accept did not return concrete *tls.Conn")
			return
		}
		if err := tc.Handshake(); err != nil {
			errCh <- err
			return
		}
		info, ok := ConnInfo(tc)
		if !ok {
			errCh <- errors.New("ConnInfo returned false after handshake")
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(tc, buf); err != nil {
			errCh <- err
			return
		}
		_, _ = tc.Write(buf)
		done <- info
	}()

	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	clientConn, err := tls.Dial("tcp", rawLn.Addr().String(), &tls.Config{
		RootCAs:    pool,
		MaxVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer clientConn.Close()
	if _, err := clientConn.Write([]byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, reply); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(reply) != "ping" {
		t.Fatalf("unexpected echo %q", string(reply))
	}

	select {
	case err := <-errCh:
		t.Fatalf("server error: %v", err)
	case info := <-done:
		if !ValidJA4(info.JA4) || info.TLSVersion != "12" || info.SNI != "" || !strings.HasPrefix(info.JA4, "t12i") {
			t.Fatalf("unexpected TLS 1.2 no-SNI info: %+v", info)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server info")
	}
}

type oneByteReadConn struct {
	net.Conn
}

func (c *oneByteReadConn) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return c.Conn.Read(p)
}

type oneByteListener struct {
	net.Listener
}

func (l *oneByteListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &oneByteReadConn{Conn: c}, nil
}

func TestFragmentedOneByteClientHello(t *testing.T) {
	cert, err := GenerateEphemeralCert("localhost", nil)
	if err != nil {
		t.Fatalf("GenerateEphemeralCert: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	tlsLn := WrapListener(&oneByteListener{Listener: rawLn}, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer tlsLn.Close()

	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)

	gotInfo := make(chan Info, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, err := tlsLn.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		tc := conn.(*tls.Conn)
		if err := tc.Handshake(); err != nil {
			errCh <- err
			return
		}
		pc, ok := tc.NetConn().(*prefixConn)
		if !ok {
			errCh <- errors.New("expected underlying *prefixConn")
			return
		}
		pc.readMu.Lock()
		bufNil := pc.buf == nil
		pc.readMu.Unlock()
		if !bufNil {
			errCh <- errors.New("prefixConn.buf was not released after replay")
			return
		}
		info, ok := ConnInfo(tc)
		if !ok {
			errCh <- errors.New("ConnInfo returned false for 1-byte fragmented ClientHello")
			return
		}
		var msg [5]byte
		if _, err := io.ReadFull(tc, msg[:]); err != nil {
			errCh <- err
			return
		}
		_, _ = tc.Write(msg[:])
		gotInfo <- info
	}()

	cc, err := tls.Dial("tcp", rawLn.Addr().String(), &tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
		NextProtos: []string{"h2"},
	})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer cc.Close()
	if _, err := cc.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	var resp [5]byte
	if _, err := io.ReadFull(cc, resp[:]); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(resp[:]) != "hello" {
		t.Fatalf("got %q want hello", string(resp[:]))
	}

	select {
	case err := <-errCh:
		t.Fatalf("server failed: %v", err)
	case info := <-gotInfo:
		if !ValidJA4(info.JA4) || info.SNI != "localhost" || info.ALPN != "h2" {
			t.Fatalf("unexpected info from 1-byte fragmented ClientHello: %+v", info)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for fragmented handshake")
	}
}

func TestAcceptNonBlockingSlowlorisAndNonTLS(t *testing.T) {
	cert, err := GenerateEphemeralCert("localhost", nil)
	if err != nil {
		t.Fatalf("GenerateEphemeralCert: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	tlsLn := WrapListener(rawLn, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer tlsLn.Close()

	// 1. Silent Slowloris TCP peer must not block Accept().
	slowClient, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatalf("slow dial: %v", err)
	}
	defer slowClient.Close()

	start := time.Now()
	c1, err := tlsLn.Accept()
	if err != nil {
		t.Fatalf("Accept(slow): %v", err)
	}
	defer c1.Close()
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("Accept blocked for %v on silent TCP client", elapsed)
	}
	if _, ok := c1.(*tls.Conn); !ok {
		t.Fatalf("Accept returned %T, want *tls.Conn", c1)
	}

	// Second client must also be accepted immediately while slowClient stays silent.
	c2Dial, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	defer c2Dial.Close()
	c2, err := tlsLn.Accept()
	if err != nil {
		t.Fatalf("Accept(second): %v", err)
	}
	defer c2.Close()

	// 2. Non-TLS first byte ('G' only, peer does not close) replays immediately without blocking.
	sConn, pConn := net.Pipe()
	defer sConn.Close()
	defer pConn.Close()

	pc := newPrefixConn(sConn, 2*time.Second)
	go func() {
		_, _ = pConn.Write([]byte("G"))
	}()
	readStart := time.Now()
	buf := make([]byte, 16)
	n, err := pc.Read(buf)
	if err != nil || n != 1 || buf[0] != 'G' {
		t.Fatalf("non-TLS first-byte read: n=%d err=%v byte=%q", n, err, buf[:n])
	}
	if elapsed := time.Since(readStart); elapsed > 200*time.Millisecond {
		t.Fatalf("non-TLS first byte blocked for %v", elapsed)
	}
	if info := pc.JA4(); info.JA4 != "" {
		t.Fatalf("expected empty JA4 for non-TLS traffic, got %+v", info)
	}

	// 3. Default peek timeout bounds silent peer on first Read when no deadline was set.
	tServer, tClient := net.Pipe()
	defer tServer.Close()
	defer tClient.Close()
	pcTimeout := newPrefixConn(tServer, 60*time.Millisecond)
	tStart := time.Now()
	_, err = pcTimeout.Read(make([]byte, 16))
	if err == nil {
		t.Fatal("expected timeout error on silent peer")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %v", err)
	}
	if elapsed := time.Since(tStart); elapsed > time.Second {
		t.Fatalf("peek timeout took too long: %v", elapsed)
	}

	// 4. Caller-configured read deadline is respected and not cleared by peek().
	eServer, eClient := net.Pipe()
	defer eServer.Close()
	defer eClient.Close()
	pcExplicit := newPrefixConn(eServer, 5*time.Second)
	if err := pcExplicit.SetReadDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	eStart := time.Now()
	_, err = pcExplicit.Read(make([]byte, 16))
	if err == nil || time.Since(eStart) > time.Second {
		t.Fatalf("expected explicit 60ms read deadline to fire, err=%v elapsed=%v", err, time.Since(eStart))
	}
}

type mockJA4Conn struct {
	net.Conn
	info Info
}

func (m *mockJA4Conn) JA4() Info { return m.info }

type unwrapLayerConn struct {
	net.Conn
}

func (u *unwrapLayerConn) Unwrap() net.Conn { return u.Conn }

type cyclicConn struct {
	net.Conn
}

func (c *cyclicConn) Unwrap() net.Conn { return c }

func TestConnInfoUnwrapDepthAndContextEdgeCases(t *testing.T) {
	want := Info{JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1", TLSVersion: "13"}
	base := &mockJA4Conn{info: want}

	// Depth 0
	if got, ok := ConnInfo(base); !ok || got.JA4 != want.JA4 {
		t.Fatalf("depth 0 failed: got=%+v ok=%v", got, ok)
	}

	// Depth 8 (boundary: must succeed)
	var wrapped net.Conn = base
	for i := 0; i < 8; i++ {
		wrapped = &unwrapLayerConn{Conn: wrapped}
	}
	if got, ok := ConnInfo(wrapped); !ok || got.JA4 != want.JA4 {
		t.Fatalf("depth 8 failed: got=%+v ok=%v", got, ok)
	}

	// Depth 9 (exceeds limit: must fail safely)
	tooDeep := &unwrapLayerConn{Conn: wrapped}
	if _, ok := ConnInfo(tooDeep); ok {
		t.Fatal("expected depth 9 to return ok=false")
	}

	// Self-cyclic conn must terminate without infinite loop.
	if _, ok := ConnInfo(&cyclicConn{}); ok {
		t.Fatal("expected cyclicConn to return ok=false")
	}

	// Nil safety
	if _, ok := ConnInfo(nil); ok {
		t.Fatal("expected ConnInfo(nil) = false")
	}
	if _, ok := FromContext(nil); ok {
		t.Fatal("expected FromContext(nil) = false")
	}
	if JA4FromContext(nil) != "" {
		t.Fatal("expected JA4FromContext(nil) == empty")
	}
	if JA4FromContext(context.Background()) != "" {
		t.Fatal("expected empty JA4 on plain context")
	}

	// ConnContext fallback for custom ja4Provider without *ja4Holder.
	ctx := ConnContext(context.Background(), wrapped)
	if got := JA4FromContext(ctx); got != want.JA4 {
		t.Fatalf("ConnContext fallback got %q want %q", got, want.JA4)
	}
}

func TestGenerateEphemeralCertAndOpSec(t *testing.T) {
	// Default empty domain falls back to localhost.
	defCert, err := GenerateEphemeralCert("", nil)
	if err != nil {
		t.Fatalf("GenerateEphemeralCert default: %v", err)
	}
	if defCert.Leaf == nil {
		t.Fatal("expected Leaf to be populated")
	}
	if defCert.Leaf.Subject.CommonName != "localhost" {
		t.Fatalf("CN=%q want localhost", defCert.Leaf.Subject.CommonName)
	}
	if len(defCert.Leaf.Subject.Organization) != 1 || defCert.Leaf.Subject.Organization[0] != "Internal Services" {
		t.Fatalf("Org=%v want [Internal Services]", defCert.Leaf.Subject.Organization)
	}
	priv, ok := defCert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P256() {
		t.Fatalf("expected ECDSA P-256 private key, got %T", defCert.PrivateKey)
	}
	if d := defCert.Leaf.NotAfter.Sub(defCert.Leaf.NotBefore); d != 24*time.Hour {
		t.Fatalf("cert validity duration=%v want 24h", d)
	}
	if err := defCert.Leaf.VerifyHostname("localhost"); err != nil {
		t.Fatalf("VerifyHostname(localhost): %v", err)
	}
	if err := defCert.Leaf.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatalf("VerifyHostname(127.0.0.1): %v", err)
	}
	if err := defCert.Leaf.VerifyHostname("::1"); err != nil {
		t.Fatalf("VerifyHostname(::1): %v", err)
	}

	// Custom domain + deduplicated SANs + OpSec verification.
	cert, err := GenerateEphemeralCert("api.corp.internal", []string{
		"API.CORP.INTERNAL",
		"edge.corp.internal",
		"edge.corp.internal",
		"10.0.0.8",
		"127.0.0.1",
		"::1",
		"   ",
	})
	if err != nil {
		t.Fatalf("GenerateEphemeralCert custom: %v", err)
	}
	if len(cert.Leaf.DNSNames) != 2 {
		t.Fatalf("expected 2 deduplicated DNSNames, got %v", cert.Leaf.DNSNames)
	}
	if len(cert.Leaf.IPAddresses) != 3 {
		t.Fatalf("expected 3 deduplicated IPAddresses, got %v", cert.Leaf.IPAddresses)
	}

	// OpSec check: raw DER and subject/issuer must never contain forbidden terms.
	forbidden := []string{"ouroboros", "helios", "hlk"}
	corpus := strings.ToLower(
		cert.Leaf.Subject.String() + " " +
			cert.Leaf.Issuer.String() + " " +
			strings.Join(cert.Leaf.DNSNames, " ") + " " +
			string(cert.Certificate[0]),
	)
	for _, word := range forbidden {
		if strings.Contains(corpus, word) {
			t.Fatalf("OpSec violation: generated cert contains forbidden substring %q", word)
		}
	}
}

func writeTestCertAndKey(t *testing.T, dir string, keyPerm os.FileMode) (string, string) {
	t.Helper()
	cert, err := GenerateEphemeralCert("localhost", nil)
	if err != nil {
		t.Fatalf("GenerateEphemeralCert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Certificate[0],
	})
	keyDER, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyDER,
	})

	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, keyPerm); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if err := os.Chmod(keyPath, keyPerm); err != nil {
		t.Fatalf("chmod key: %v", err)
	}
	return certPath, keyPath
}

func TestLoadCertFilesHardening(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCertAndKey(t, dir, 0o600)

	// 1. Valid 0600 key succeeds.
	loaded, err := LoadCertFiles(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadCertFiles valid 0600 failed: %v", err)
	}
	if loaded.Leaf == nil || loaded.Leaf.Subject.CommonName != "localhost" {
		t.Fatalf("unexpected loaded cert Leaf: %+v", loaded.Leaf)
	}

	// 2. Permissive key modes (0644, 0640, 0604) must be rejected on non-Windows.
	if runtime.GOOS != "windows" {
		for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o666} {
			if err := os.Chmod(keyPath, mode); err != nil {
				t.Fatalf("chmod %04o: %v", mode, err)
			}
			if _, err := LoadCertFiles(certPath, keyPath); err == nil {
				t.Fatalf("expected LoadCertFiles to reject key mode %04o", mode)
			}
		}
		// 0400 (read-only owner) is allowed (Perm()&0077 == 0).
		if err := os.Chmod(keyPath, 0o400); err != nil {
			t.Fatalf("chmod 0400: %v", err)
		}
		if _, err := LoadCertFiles(certPath, keyPath); err != nil {
			t.Fatalf("expected 0400 key to succeed, got %v", err)
		}
		_ = os.Chmod(keyPath, 0o600)
	}

	// 3. Symlinks for cert or key must be rejected.
	certLink := filepath.Join(dir, "cert.link")
	keyLink := filepath.Join(dir, "key.link")
	if err := os.Symlink(certPath, certLink); err != nil {
		t.Fatalf("symlink cert: %v", err)
	}
	if err := os.Symlink(keyPath, keyLink); err != nil {
		t.Fatalf("symlink key: %v", err)
	}
	if _, err := LoadCertFiles(certLink, keyPath); err == nil {
		t.Fatal("expected symlink certPath to be rejected")
	}
	if _, err := LoadCertFiles(certPath, keyLink); err == nil {
		t.Fatal("expected symlink keyPath to be rejected")
	}

	// 4. Directory / non-regular file rejected.
	if _, err := LoadCertFiles(dir, keyPath); err == nil {
		t.Fatal("expected directory certPath to be rejected")
	}

	// 5. Oversized file (> MaxCertFileBytes) rejected.
	bigCert := filepath.Join(dir, "big.crt")
	if err := os.WriteFile(bigCert, bytes.Repeat([]byte("A"), MaxCertFileBytes+1), 0o644); err != nil {
		t.Fatalf("write big cert: %v", err)
	}
	if _, err := LoadCertFiles(bigCert, keyPath); err == nil {
		t.Fatal("expected oversized cert file to be rejected")
	}

	// 6. Empty file & empty path rejected.
	emptyFile := filepath.Join(dir, "empty.crt")
	if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
		t.Fatalf("write empty file: %v", err)
	}
	if _, err := LoadCertFiles(emptyFile, keyPath); err == nil {
		t.Fatal("expected empty cert file to be rejected")
	}
	if _, err := LoadCertFiles("", keyPath); err == nil {
		t.Fatal("expected empty certPath to be rejected")
	}
	if _, err := LoadCertFiles(certPath, ""); err == nil {
		t.Fatal("expected empty keyPath to be rejected")
	}

	// 7. Mismatched cert and key rejected.
	otherDir := t.TempDir()
	_, otherKey := writeTestCertAndKey(t, otherDir, 0o600)
	if _, err := LoadCertFiles(certPath, otherKey); err == nil {
		t.Fatal("expected mismatched cert/key pair to be rejected")
	}
}

func TestPrefixConnLargeHelloAndMalformedRecords(t *testing.T) {
	// 1. Large ClientHello (> initialPeekBuf=2048 bytes) via padding extension 0x0015.
	largeHello := buildSyntheticClientHello(0x0303,
		[]uint16{0x1301, 0x1302},
		[]syntheticExt{
			buildSNIExt(0x00, "large.example.internal"),
			buildALPNExt([]byte("h2")),
			buildSupportedVersionsExt(0x0304),
			{typ: 0x0015, data: make([]byte, 3000)},
		},
	)
	if len(largeHello) <= initialPeekBuf || len(largeHello) > MaxClientHelloBytes {
		t.Fatalf("unexpected largeHello length %d", len(largeHello))
	}
	raw := &sliceReplayConn{data: largeHello, chunk: 512}
	pc := newPrefixConn(raw, time.Second)
	if pc.Unwrap() != raw {
		t.Fatal("prefixConn.Unwrap() did not return underlying conn")
	}
	if err := pc.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	replayed, err := io.ReadAll(pc)
	if err != nil {
		t.Fatalf("ReadAll largeHello: %v", err)
	}
	if !bytes.Equal(replayed, largeHello) {
		t.Fatalf("largeHello replay mismatch: got %d want %d", len(replayed), len(largeHello))
	}
	info := pc.JA4()
	if !ValidJA4(info.JA4) || info.SNI != "large.example.internal" || info.ALPN != "h2" {
		t.Fatalf("unexpected JA4 from largeHello: %+v", info)
	}

	// 2. Non-ClientHello TLS Handshake record (ServerHello 0x02) replays losslessly.
	nonHello := []byte{0x16, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0xaa, 0xbb}
	pc2 := newPrefixConn(&sliceReplayConn{data: nonHello, chunk: 1}, 0)
	got2, err := io.ReadAll(pc2)
	if err != nil || !bytes.Equal(got2, nonHello) {
		t.Fatalf("non-ClientHello replay failed: err=%v got=%x", err, got2)
	}
	if pc2.JA4().JA4 != "" {
		t.Fatalf("expected empty JA4 for non-ClientHello, got %+v", pc2.JA4())
	}

	// 3. Oversized TLS record header (> MaxClientHelloBytes) stops peeking and replays losslessly.
	oversizedHdr := []byte{0x16, 0x03, 0x01, 0x40, 0x00, 0x01, 0x00}
	pc3 := newPrefixConn(&sliceReplayConn{data: oversizedHdr, chunk: 3}, 0)
	got3, err := io.ReadAll(pc3)
	if err != nil || !bytes.Equal(got3, oversizedHdr) {
		t.Fatalf("oversized header replay failed: err=%v got=%x", err, got3)
	}
	if pc3.JA4().JA4 != "" {
		t.Fatalf("expected empty JA4 for oversized header, got %+v", pc3.JA4())
	}

	// 4. ConnContext with nil context and plain conn without JA4.
	if ctx := ConnContext(nil, raw); ctx == nil || JA4FromContext(ctx) != "" {
		t.Fatalf("unexpected ConnContext(nil, raw) result: %v", ctx)
	}
}

func TestParseClientHelloMalformedExtensions(t *testing.T) {
	badExtCases := []syntheticExt{
		{typ: extTypeSNI, data: []byte{0x00}},                                   // truncated SNI list len
		{typ: extTypeSNI, data: []byte{0x00, 0x05, 0x00, 0x00, 0x01}},           // SNI listLen mismatch
		{typ: extTypeSNI, data: []byte{0x00, 0x02, 0x00, 0x01}},                 // SNI entry < 3 bytes
		{typ: extTypeSNI, data: []byte{0x00, 0x03, 0x00, 0x00, 0x05}},           // SNI host overflows list
		{typ: extTypeALPN, data: []byte{0x00}},                                  // truncated ALPN
		{typ: extTypeALPN, data: []byte{0x00, 0x05, 0x01, 'a'}},                 // ALPN listLen mismatch
		{typ: extTypeALPN, data: []byte{0x00, 0x01, 0x00}},                      // zero-length ALPN entry
		{typ: extTypeSupportedVersions, data: []byte{}},                         // empty supported_versions
		{typ: extTypeSupportedVersions, data: []byte{0x03, 0x03, 0x04, 0x00}},   // odd length
		{typ: extTypeSignatureAlgs, data: []byte{0x00}},                         // truncated sig_algs
		{typ: extTypeSignatureAlgs, data: []byte{0x00, 0x03, 0x04, 0x03, 0x00}}, // odd sig_algs len
	}
	for i, ext := range badExtCases {
		raw := buildSyntheticClientHello(0x0303, []uint16{0x1301}, []syntheticExt{ext})
		if _, err := ParseClientHello(raw); err == nil {
			t.Fatalf("malformed ext case %d (type=0x%04x) unexpectedly succeeded", i, ext.typ)
		}
	}
}
