package sshdecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func buildKexInitPayload(lists ...string) []byte {
	var buf bytes.Buffer
	buf.WriteByte(msgKexInit)
	// 16-byte deterministic test cookie.
	buf.Write([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10})
	var lenBuf [4]byte
	for _, s := range lists {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		buf.Write(lenBuf[:])
		buf.WriteString(s)
	}
	// If full 10 name-lists supplied, append RFC 4253 trailing boolean + reserved uint32.
	if len(lists) >= 10 {
		buf.WriteByte(0)
		buf.Write([]byte{0, 0, 0, 0})
	}
	return buf.Bytes()
}

func buildSSHPacket(payload []byte) []byte {
	// RFC 4253 §6: (4 + 1 + len(payload) + padLen) % 8 == 0, padLen >= 4.
	const blockSize = 8
	padLen := blockSize - ((5 + len(payload)) % blockSize)
	if padLen < 4 {
		padLen += blockSize
	}
	pktLen := uint32(1 + len(payload) + padLen)
	var out bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], pktLen)
	out.Write(hdr[:])
	out.WriteByte(byte(padLen))
	out.Write(payload)
	out.Write(bytes.Repeat([]byte{0xaa}, padLen))
	return out.Bytes()
}

func newTestStore(t testing.TB) *engine.Store {
	t.Helper()
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	store, err := engine.New(w, engine.Defaults(), engine.Options{
		InstanceSecret:   []byte("sshdecoy-test-secret-0123456789ab"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

var (
	openSSH76Payload = buildKexInitPayload(
		"curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha1,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,ext-info-c",
		"ecdsa-sha2-nistp256-cert-v01@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-rsa",
		"chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
		"chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
		"umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
		"umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
		"none,zlib@openssh.com",
		"none,zlib@openssh.com",
		"",
		"",
	)
	openSSH76ExpectedHash = "d92395c5fe10c5e5889e2fc36e17bd04"

	paramiko24Payload = buildKexInitPayload(
		"ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,diffie-hellman-group-exchange-sha1,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
		"ssh-ed25519,ecdsa-sha2-nistp256,ssh-rsa,ssh-dss",
		"aes128-ctr,aes192-ctr,aes256-ctr,aes128-cbc,aes192-cbc,aes256-cbc,blowfish-cbc,3des-cbc",
		"aes128-ctr,aes192-ctr,aes256-ctr,aes128-cbc,aes192-cbc,aes256-cbc,blowfish-cbc,3des-cbc",
		"hmac-sha2-256,hmac-sha2-512,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1,hmac-md5,hmac-sha1-96,hmac-md5-96",
		"hmac-sha2-256,hmac-sha2-512,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1,hmac-md5,hmac-sha1-96,hmac-md5-96",
		"none",
		"none",
		"",
		"",
	)
	paramiko24ExpectedHash = "ed80df86ee157593168520f4082a10b8"

	goXCryptoSSHPayload = buildKexInitPayload(
		"curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1",
		"ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-256,rsa-sha2-512,ssh-rsa",
		"aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr",
		"aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr",
		"hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha1,hmac-sha1-96",
		"hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha1,hmac-sha1-96",
		"none",
		"none",
		"",
		"",
	)
	goXCryptoSSHExpectedHash = "72bc6ba4164aa6e7d9122c1e853ed8a4"
)

func TestComputeHASSHVectors(t *testing.T) {
	cases := []struct {
		name     string
		payload  []byte
		wantHash string
		wantKex  string
		wantComp string
	}{
		{
			name:     "OpenSSH_7.6",
			payload:  openSSH76Payload,
			wantHash: openSSH76ExpectedHash,
			wantKex:  "curve25519-sha256,",
			wantComp: ";none,zlib@openssh.com",
		},
		{
			name:     "Paramiko_2.4",
			payload:  paramiko24Payload,
			wantHash: paramiko24ExpectedHash,
			wantKex:  "ecdh-sha2-nistp256,",
			wantComp: ";none",
		},
		{
			name:     "Go_x_crypto_ssh",
			payload:  goXCryptoSSHPayload,
			wantHash: goXCryptoSSHExpectedHash,
			wantKex:  "curve25519-sha256,",
			wantComp: ";none",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkt := buildSSHPacket(tc.payload)
			parsed, n, err := ReadPacket(bytes.NewReader(pkt), MaxPacketBytes)
			if err != nil {
				t.Fatalf("ReadPacket failed: %v", err)
			}
			if n != len(pkt) {
				t.Fatalf("ReadPacket rawBytesRead = %d, want %d", n, len(pkt))
			}
			if !bytes.Equal(parsed, tc.payload) {
				t.Fatalf("ReadPacket payload mismatch")
			}

			hash, raw, err := ComputeHASSH(parsed)
			if err != nil {
				t.Fatalf("ComputeHASSH failed: %v", err)
			}
			if hash != tc.wantHash {
				t.Fatalf("HASSH = %q, want %q (raw=%q)", hash, tc.wantHash, raw)
			}
			if !strings.HasPrefix(raw, tc.wantKex) || !strings.HasSuffix(raw, tc.wantComp) {
				t.Fatalf("unexpected HASSH raw format: %q", raw)
			}
			if strings.Count(raw, ";") != 3 {
				t.Fatalf("expected 3 semicolons in HASSH raw, got %q", raw)
			}
		})
	}
}

func TestReadPacketAndComputeHASSHBoundsAndMalformed(t *testing.T) {
	// 1. Nil reader.
	if _, _, err := ReadPacket(nil, MaxPacketBytes); err == nil {
		t.Fatal("expected error for nil reader")
	}

	// 2. Empty / truncated 4-byte header.
	if _, n, err := ReadPacket(bytes.NewReader([]byte{0x00, 0x01}), MaxPacketBytes); err == nil || n != 2 {
		t.Fatalf("truncated header: got n=%d err=%v, want n=2 non-nil err", n, err)
	}

	// 3. Zero packet_length.
	if _, _, err := ReadPacket(bytes.NewReader([]byte{0, 0, 0, 0}), MaxPacketBytes); !errors.Is(err, ErrInvalidPacket) {
		t.Fatalf("zero packet_length: got %v, want ErrInvalidPacket", err)
	}

	// 4. Oversized packet: wire length MaxPacketBytes+4 > MaxPacketBytes.
	var bigHdr [4]byte
	binary.BigEndian.PutUint32(bigHdr[:], uint32(MaxPacketBytes))
	if _, n, err := ReadPacket(bytes.NewReader(bigHdr[:]), MaxPacketBytes); !errors.Is(err, ErrPacketTooLarge) || n != 4 {
		t.Fatalf("oversized packet: got n=%d err=%v, want n=4 ErrPacketTooLarge", n, err)
	}

	// 5. 32-bit overflow attempt (0xFFFFFFFF) must fail cleanly before allocation.
	if _, n, err := ReadPacket(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}), MaxPacketBytes); !errors.Is(err, ErrPacketTooLarge) || n != 4 {
		t.Fatalf("uint32 max packet: got n=%d err=%v, want n=4 ErrPacketTooLarge", n, err)
	}

	// 6. Truncated packet body: header says 64 bytes, only 10 bytes follow.
	trunc := make([]byte, 4+10)
	binary.BigEndian.PutUint32(trunc[:4], 64)
	if _, n, err := ReadPacket(bytes.NewReader(trunc), MaxPacketBytes); !errors.Is(err, ErrInvalidPacket) || n != 14 {
		t.Fatalf("truncated body: got n=%d err=%v, want n=14 ErrInvalidPacket", n, err)
	}

	// 7. Invalid padding_length >= packet_length.
	badPad := []byte{0, 0, 0, 8, 8, 1, 2, 3, 4, 5, 6, 7}
	if _, _, err := ReadPacket(bytes.NewReader(badPad), MaxPacketBytes); !errors.Is(err, ErrInvalidPacket) {
		t.Fatalf("bad padding: got %v, want ErrInvalidPacket", err)
	}

	// 8. Empty payload (packet_length=5, padding_length=4 -> payloadLen=0).
	emptyPayload := []byte{0, 0, 0, 5, 4, 0, 0, 0, 0}
	if _, _, err := ReadPacket(bytes.NewReader(emptyPayload), MaxPacketBytes); !errors.Is(err, ErrInvalidPacket) {
		t.Fatalf("empty payload: got %v, want ErrInvalidPacket", err)
	}

	// 9. ComputeHASSH malformed inputs (must never panic).
	badKexCases := []struct {
		name string
		data []byte
	}{
		{"nil", nil},
		{"short_16", make([]byte, 16)},
		{"wrong_msg_type", append([]byte{21}, make([]byte, 64)...)},
		{"header_only_no_lists", append([]byte{msgKexInit}, make([]byte, 16)...)},
		{"truncated_list_len", append([]byte{msgKexInit}, make([]byte, 18)...)},
		{"oob_list_len_max_uint32", func() []byte {
			b := make([]byte, 21)
			b[0] = msgKexInit
			binary.BigEndian.PutUint32(b[17:21], 0xffffffff)
			return b
		}()},
		{"oob_list_len_exceeds_buf", func() []byte {
			b := make([]byte, 25)
			b[0] = msgKexInit
			binary.BigEndian.PutUint32(b[17:21], 100)
			return b
		}()},
		{"non_printable_control_byte", buildKexInitPayload(
			"curve25519\x00evil", "", "aes128-ctr", "", "hmac-sha2-256", "", "none",
		)},
		{"semicolon_delimiter_injection", buildKexInitPayload(
			"curve25519-sha256;injected", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none",
		)},
		{"only_6_lists", buildKexInitPayload("kex", "hk", "enc", "enc", "mac", "mac")},
	}
	for _, tc := range badKexCases {
		t.Run("bad_kex_"+tc.name, func(t *testing.T) {
			if _, _, err := ComputeHASSH(tc.data); !errors.Is(err, ErrInvalidKexInit) {
				t.Fatalf("ComputeHASSH(%s): got err=%v, want ErrInvalidKexInit", tc.name, err)
			}
		})
	}
}

func TestConfigNormalization(t *testing.T) {
	def := DefaultConfig()
	if def.Banner != DefaultBanner || def.MaxConns != DefaultMaxConns || def.ReadTimeout != DefaultReadTimeout {
		t.Fatalf("unexpected DefaultConfig: %+v", def)
	}

	s1 := New(nil, Config{
		Banner:   "SSH-2.0-CustomBanner\r\nInjected-Line",
		MaxConns: 9999,
		DelayMin: -5 * time.Second,
		DelayMax: -1 * time.Second,
	})
	if s1.banner != "SSH-2.0-CustomBanner" {
		t.Fatalf("sanitized banner = %q, want SSH-2.0-CustomBanner", s1.banner)
	}
	if s1.cfg.MaxConns != 512 {
		t.Fatalf("clamped MaxConns = %d, want 512", s1.cfg.MaxConns)
	}
	if s1.cfg.DelayMin != 0 || s1.cfg.DelayMax != 0 {
		t.Fatalf("clamped delays = %v..%v, want 0..0", s1.cfg.DelayMin, s1.cfg.DelayMax)
	}
	if s1.cfg.ReadTimeout != DefaultReadTimeout {
		t.Fatalf("default ReadTimeout = %v, want %v", s1.cfg.ReadTimeout, DefaultReadTimeout)
	}

	s2 := New(nil, Config{
		Banner:   "OpenSSH_Custom_" + strings.Repeat("x", 400),
		MaxConns: -3,
		DelayMin: 200 * time.Millisecond,
		DelayMax: 50 * time.Millisecond,
	})
	if !strings.HasPrefix(s2.banner, "SSH-2.0-") || len(s2.banner) > MaxBannerBytes-2 {
		t.Fatalf("normalized long banner invalid (len=%d): %q", len(s2.banner), s2.banner)
	}
	if s2.cfg.MaxConns != 1 {
		t.Fatalf("negative MaxConns clamped to %d, want 1", s2.cfg.MaxConns)
	}
	if s2.cfg.DelayMax != 200*time.Millisecond {
		t.Fatalf("DelayMax < DelayMin should clamp to DelayMin, got %v", s2.cfg.DelayMax)
	}
}

func TestServerLoopbackHandshakeAndSnapshot(t *testing.T) {
	store := newTestStore(t)
	srv := New(store, DefaultConfig())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, ln)
	}()

	// 1. Valid RFC 4253 banner + OpenSSH 7.6 KEXINIT handshake.
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReader(conn)
	serverBanner, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read server banner: %v", err)
	}
	if serverBanner != DefaultBanner+"\r\n" {
		t.Fatalf("server banner = %q, want %q", serverBanner, DefaultBanner+"\r\n")
	}

	clientBanner := "SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.3\r\n"
	kexPkt := buildSSHPacket(openSSH76Payload)
	if _, err := conn.Write(append([]byte(clientBanner), kexPkt...)); err != nil {
		t.Fatalf("write client handshake: %v", err)
	}

	// Decoy must close cleanly with zero auth/shell bytes after the server banner.
	extra, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("expected clean EOF after KEXINIT, got err: %v", err)
	}
	if len(extra) != 0 {
		t.Fatalf("expected zero extra bytes after server banner, got %q", extra)
	}
	_ = conn.Close()

	snap := store.Snapshot()
	if len(snap.Active) == 0 {
		t.Fatalf("expected active campaign in store.Snapshot(), got 0")
	}

	var foundEvent bool
	for _, ev := range snap.Events {
		if ev.Method == "SSH" && ev.RouteKind == "ssh_decoy" && ev.ResourceID == openSSH76ExpectedHash {
			foundEvent = true
			if ev.Path != "/ssh/kexinit" {
				t.Errorf("SSH KEXINIT event path = %q, want /ssh/kexinit", ev.Path)
			}
			if ev.Status != 200 {
				t.Errorf("SSH event status = %d, want 200", ev.Status)
			}
			if ev.IP != "127.0.0.1" {
				t.Errorf("SSH event IP = %q, want 127.0.0.1", ev.IP)
			}
		}
	}
	if !foundEvent {
		t.Fatalf("did not find SSH KEXINIT event with HASSH %q in snapshot events: %+v", openSSH76ExpectedHash, snap.Events)
	}

	var foundSignal bool
	for _, sig := range snap.Signals.Items {
		if sig.Rule == engine.SignalExploitProbeCaptured {
			foundSignal = true
			break
		}
	}
	if !foundSignal {
		t.Fatalf("expected %q signal in snapshot, got %+v", engine.SignalExploitProbeCaptured, snap.Signals.Items)
	}

	// 2. Oversized malformed SSH packet after valid banner must close cleanly without panic.
	badConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = badConn.SetDeadline(time.Now().Add(3 * time.Second))
	badBR := bufio.NewReader(badConn)
	if _, err := badBR.ReadString('\n'); err != nil {
		t.Fatalf("read server banner for badConn: %v", err)
	}
	badPayload := append([]byte("SSH-2.0-OversizedProbe\r\n"), 0xff, 0xff, 0xff, 0xff)
	if _, err := badConn.Write(badPayload); err != nil {
		t.Fatalf("write bad payload: %v", err)
	}
	if _, err := io.ReadAll(badBR); err != nil {
		t.Fatalf("expected clean close on oversized packet, got %v", err)
	}
	_ = badConn.Close()

	// 3. Non-SSH scanner probe must not wait on ReadTimeout and records /ssh event.
	httpConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = httpConn.SetDeadline(time.Now().Add(2 * time.Second))
	httpBR := bufio.NewReader(httpConn)
	if _, err := httpBR.ReadString('\n'); err != nil {
		t.Fatalf("read server banner for httpConn: %v", err)
	}
	if _, err := io.WriteString(httpConn, "GET / HTTP/1.1\r\n"); err != nil {
		t.Fatalf("write non-ssh line: %v", err)
	}
	if _, err := io.ReadAll(httpBR); err != nil {
		t.Fatalf("expected clean close on non-ssh probe, got %v", err)
	}
	_ = httpConn.Close()

	snap2 := store.Snapshot()
	var foundBannerOnly bool
	for _, ev := range snap2.Events {
		if ev.Method == "SSH" && ev.RouteKind == "ssh_decoy" && ev.Path == "/ssh" {
			foundBannerOnly = true
			break
		}
	}
	if !foundBannerOnly {
		t.Fatalf("expected banner-only /ssh event in snapshot, got %+v", snap2.Events)
	}

	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve returned unexpected error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit promptly after context cancel")
	}
}

func TestServerMaxConnsSemaphoreCap(t *testing.T) {
	store := newTestStore(t)
	srv := New(store, Config{
		Banner:      DefaultBanner,
		MaxConns:    2,
		ReadTimeout: 3 * time.Second,
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, ln)
	}()

	// Occupy both semaphore slots with connections that read the server banner
	// and stall before sending their client banner.
	dialAndHold := func() net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "SSH-2.0-") {
			_ = c.Close()
			t.Fatalf("expected server banner on held conn, got %q err=%v", line, err)
		}
		return c
	}

	c1 := dialAndHold()
	defer c1.Close()
	c2 := dialAndHold()
	defer c2.Close()

	// Third connection must NOT be accepted / sent a banner while 2/2 slots are full.
	c3, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()

	_ = c3.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var probeBuf [32]byte
	if n, err := c3.Read(probeBuf[:]); err == nil || n > 0 {
		t.Fatalf("3rd connection received %d bytes while MaxConns=2 slots were full (err=%v)", n, err)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected timeout on 3rd connection while semaphore full, got %v", err)
	}

	// Releasing c1 frees a semaphore slot so c3 immediately proceeds and captures Paramiko HASSH.
	_ = c1.Close()
	_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
	br3 := bufio.NewReader(c3)
	banner3, err := br3.ReadString('\n')
	if err != nil || banner3 != DefaultBanner+"\r\n" {
		t.Fatalf("c3 did not receive banner after slot freed: got %q err=%v", banner3, err)
	}
	handshake := append([]byte("SSH-2.0-paramiko_2.4.2\r\n"), buildSSHPacket(paramiko24Payload)...)
	if _, err := c3.Write(handshake); err != nil {
		t.Fatalf("c3 write handshake: %v", err)
	}
	if _, err := io.ReadAll(br3); err != nil {
		t.Fatalf("c3 expected clean EOF: %v", err)
	}

	snap := store.Snapshot()
	var foundParamiko bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "ssh_decoy" && ev.ResourceID == paramiko24ExpectedHash {
			foundParamiko = true
			break
		}
	}
	if !foundParamiko {
		t.Fatalf("expected Paramiko HASSH %q in snapshot after semaphore slot freed", paramiko24ExpectedHash)
	}

	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit promptly after context cancel")
	}
}

func TestServerContextCancelDuringTarpitSleep(t *testing.T) {
	store := newTestStore(t)
	srv := New(store, Config{
		Banner:      DefaultBanner,
		MaxConns:    4,
		DelayMin:    5 * time.Second,
		DelayMax:    6 * time.Second,
		ReadTimeout: 2 * time.Second,
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, ln)
	}()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	br := bufio.NewReader(conn)
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatalf("read banner: %v", err)
	}
	handshake := append([]byte("SSH-2.0-Go\r\n"), buildSSHPacket(goXCryptoSSHPayload)...)
	if _, err := conn.Write(handshake); err != nil {
		t.Fatalf("write handshake: %v", err)
	}

	// Give the server handler enough time to parse KEXINIT and enter the 5s..6s tarpit sleep.
	time.Sleep(60 * time.Millisecond)

	cancelAt := time.Now()
	cancel()

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve error on cancel during tarpit: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Serve blocked on tarpit sleep instead of cancelling promptly")
	}
	if elapsed := time.Since(cancelAt); elapsed > 750*time.Millisecond {
		t.Fatalf("Serve took too long (%v) to cancel during 5s tarpit sleep", elapsed)
	}

	// Verify the peer connection closed cleanly and the HASSH probe was recorded.
	_, _ = io.ReadAll(br)
	snap := store.Snapshot()
	var foundGoHASSH bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "ssh_decoy" && ev.ResourceID == goXCryptoSSHExpectedHash {
			foundGoHASSH = true
			break
		}
	}
	if !foundGoHASSH {
		t.Fatalf("expected Go x/crypto/ssh HASSH %q recorded despite tarpit cancellation", goXCryptoSSHExpectedHash)
	}
}
