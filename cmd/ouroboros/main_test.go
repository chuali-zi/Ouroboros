package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/pgdecoy"
)

func TestCommandLine(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "scenario.json")
	if e := os.WriteFile(file, config.Default, 0600); e != nil {
		t.Fatal(e)
	}
	for _, v := range []struct {
		cmd     string
		ok      bool
		include string
	}{
		{"help", true, "loopback-only"},
		{"version", true, "Ouroboros v3.2.0"},
		{"check", true, "Helios Cloud Ops"},
		{"check -campaigns 512 -max-depth 32 -events 1024 -idle 120 -lifetime 600 -delay-min 50ms -delay-max 200ms -trust-proxy -log-format ocsf -epoch-interval 5m -epoch-grace 3", true, "epoch=5m0s grace=3"},
		{"check -webhook https://soc.internal/hooks/ouroboros -webhook-secret super-secret-not-echoed", true, "campaigns=256"},
		{"check -epoch-interval 30s", false, ""},
		{"check -epoch-interval 5m -epoch-grace 0", false, ""},
		{"check -epoch-interval 5m -epoch-grace 7", false, ""},
		{"check -log-format xml", false, ""},
		{"check -webhook ftp://invalid.example", false, ""},
		{"check -campaigns 0", false, ""},
		{"check -max-depth 3", false, ""},
		{"check -events 16", false, ""},
		{"check -delay-min 2s -delay-max 1s", false, ""},
		{"serve -console off -key-file missing -listen 127.0.0.1:0", false, ""},
		{"serve -console 0.0.0.0:0 -listen 127.0.0.1:0", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -ssh-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -redis-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -pg-listen invalid-addr", false, ""},
		{"unknown", false, ""},
		{"check -unknown", false, ""},
		{"check unexpected", false, ""},
		{"demo -out -", true, "ARTEX-01"},
		{"demo extra", false, ""},
	} {
		var b bytes.Buffer
		ctx, stop := context.WithCancel(context.Background())
		stop()
		err := run(ctx, strings.Fields(v.cmd), &b)
		if (err == nil) != v.ok || !strings.Contains(b.String(), v.include) {
			t.Errorf("cmd=%q err=%v ok=%v out=%q", v.cmd, err, v.ok, b.String())
		}
		if strings.Contains(b.String(), "super-secret-not-echoed") {
			t.Errorf("cmd=%q echoed webhook secret in output", v.cmd)
		}
	}

	if err := run(context.Background(), []string{"check", "-scenario", file}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}

	demoPath := filepath.Join(dir, "sample.html")
	args := []string{"demo", "-out", demoPath}
	if err := run(context.Background(), args, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(demoPath)
	if err != nil || !bytes.Contains(raw, []byte("ARTEX-01")) || !bytes.Contains(raw, []byte("SCAN-02")) {
		t.Fatal("missing offline 16-step ARTEX replay")
	}
	if err := run(context.Background(), args, &bytes.Buffer{}); err == nil {
		t.Fatal("overwrote existing export")
	}
}

func TestServeFlagsAndLogFile(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "events.ocsf.jsonl")
	const whSecret = "whsec_never_echo_this_secret_value"
	var b bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := run(ctx, []string{
		"serve",
		"-listen", "0.0.0.0:0",
		"-console", "127.0.0.1:0",
		"-ssh-listen", "127.0.0.1:0",
		"-redis-listen", "127.0.0.1:0",
		"-pg-listen", "127.0.0.1:0",
		"-epoch-interval", "10m",
		"-epoch-grace", "2",
		"-log", logFile,
		"-log-format", "ocsf",
		"-webhook", "https://soc.internal/hooks/ouroboros",
		"-webhook-secret", whSecret,
		"-delay-min", "10ms",
		"-delay-max", "50ms",
		"-trust-proxy",
	}, &b)
	if err != nil {
		t.Fatalf("serve failed: %v", err)
	}
	out := b.String()
	for _, want := range []string{"Target:", "Observer (loopback-only):", "SSH Decoy:", "Redis Decoy:", "PostgreSQL Decoy:", "Epoch MTD:", "Telemetry Log (OCSF):", "(HMAC-SHA256 signed)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("serve output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, whSecret) {
		t.Fatalf("webhook secret leaked in serve output: %s", out)
	}
	info, err := os.Stat(logFile)
	if err != nil {
		t.Fatalf("log file not created: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatalf("log file mode %o is not 0600", info.Mode().Perm())
	}
}

func TestKeyFile(t *testing.T) {
	first, err := accessKey("")
	if err != nil || len(first) != 43 {
		t.Fatal("temporary access value")
	}
	next, err := accessKey("")
	if err != nil || first == next {
		t.Fatal("duplicate temporary value")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "key")
	for _, s := range []string{"", strings.Repeat("a", 31), strings.Repeat("a", 129), strings.Repeat("a", 200), first + "#", first + " ", first + "\nvalue"} {
		if e := os.WriteFile(file, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
		key, e := accessKey(file)
		if s == first+" " {
			if e != nil || key != first {
				t.Fatal("trim failed")
			}
		} else if e == nil {
			t.Fatal("accepted invalid key")
		}
	}
	if err := os.WriteFile(file, []byte(first+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if k, e := accessKey(file); e != nil || k != first {
		t.Fatal("owner key file")
	}
	var b bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := run(ctx, []string{"serve", "-listen", "127.0.0.1:0", "-console", "127.0.0.1:0", "-key-file", file}, &b); e != nil || strings.Contains(b.String(), first) || strings.Contains(b.String(), "#key=") {
		t.Fatalf("key exposed or serve failed: err=%v out=%s", e, b.String())
	}
	if _, e := accessKey(dir); e == nil {
		t.Fatal("accepted directory")
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "alias")
		if err := os.Symlink(file, link); err != nil {
			t.Fatal(err)
		}
		if _, e := accessKey(link); e == nil {
			t.Fatal("accepted symlink")
		}
		if e := os.Chmod(file, 0644); e != nil {
			t.Fatal(e)
		}
		if _, e := accessKey(file); e == nil {
			t.Fatal("accepted readable key")
		}
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestServeRedisAndPGDecoyEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "e2e.ocsf.jsonl")

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-redis-listen", "127.0.0.1:0",
			"-pg-listen", "127.0.0.1:0",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, observerKey, redisAddr, pgAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					obs := strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): "))
					observerBase, observerKey, _ = strings.Cut(obs, "#key=")
				case strings.HasPrefix(line, "Redis Decoy: "):
					redisAddr = strings.TrimSpace(strings.TrimPrefix(line, "Redis Decoy: "))
				case strings.HasPrefix(line, "PostgreSQL Decoy: "):
					pgAddr = strings.TrimSpace(strings.TrimPrefix(line, "PostgreSQL Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || observerKey == "" || redisAddr == "" || pgAddr == "" {
		cancel()
		t.Fatalf("failed to parse startup addresses:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}

	// 1. Fetch /.env to steal REDIS_URL & DATABASE_URL HoneyTokens.
	envResp, err := client.Get(strings.TrimRight(targetURL, "/") + "/.env")
	if err != nil {
		t.Fatalf("GET /.env: %v", err)
	}
	envBody, _ := io.ReadAll(envResp.Body)
	_ = envResp.Body.Close()
	if envResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.env status=%d", envResp.StatusCode)
	}
	var redisPass, pgUser, pgPass, pgDB string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "REDIS_URL=") {
			u, err := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "REDIS_URL=")))
			if err != nil {
				t.Fatalf("parse REDIS_URL: %v", err)
			}
			redisPass, _ = u.User.Password()
		}
		if strings.HasPrefix(line, "DATABASE_URL=") {
			u, err := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "DATABASE_URL=")))
			if err != nil {
				t.Fatalf("parse DATABASE_URL: %v", err)
			}
			pgUser = u.User.Username()
			pgPass, _ = u.User.Password()
			pgDB = strings.TrimPrefix(u.Path, "/")
		}
	}
	if redisPass == "" || pgPass == "" {
		t.Fatalf("missing redis/pg passwords in /.env:\n%s", string(envBody))
	}

	// 2. Dial Redis decoy -> CLIENT SETNAME + AUTH + INFO + GET session:admin + QUIT -> wait EOF.
	redisConn, err := net.DialTimeout("tcp", redisAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial redis decoy %s: %v", redisAddr, err)
	}
	_ = redisConn.SetDeadline(time.Now().Add(5 * time.Second))
	writeRESP := func(args ...string) {
		t.Helper()
		var buf bytes.Buffer
		fmt.Fprintf(&buf, "*%d\r\n", len(args))
		for _, a := range args {
			fmt.Fprintf(&buf, "$%d\r\n%s\r\n", len(a), a)
		}
		if _, err := redisConn.Write(buf.Bytes()); err != nil {
			t.Fatalf("redis write %v: %v", args, err)
		}
	}
	rbr := bufio.NewReader(redisConn)
	readRESPBulkOrSimple := func() string {
		t.Helper()
		line, err := rbr.ReadString('\n')
		if err != nil {
			t.Fatalf("redis read header: %v", err)
		}
		line = strings.TrimSuffix(line, "\r\n")
		if len(line) > 0 && line[0] == '$' {
			n, err := strconv.Atoi(line[1:])
			if err != nil || n < 0 {
				t.Fatalf("unexpected redis bulk header %q", line)
			}
			buf := make([]byte, n+2)
			if _, err := io.ReadFull(rbr, buf); err != nil {
				t.Fatalf("redis read bulk body: %v", err)
			}
			return string(buf[:n])
		}
		return line
	}
	writeRESP("CLIENT", "SETNAME", "cli-redis-e2e")
	if got := readRESPBulkOrSimple(); got != "+OK" {
		t.Fatalf("CLIENT SETNAME=%q, want +OK", got)
	}
	writeRESP("AUTH", "default", redisPass)
	if got := readRESPBulkOrSimple(); got != "+OK" {
		t.Fatalf("AUTH=%q, want +OK", got)
	}
	writeRESP("INFO")
	if info := readRESPBulkOrSimple(); !strings.Contains(info, "redis_version:") {
		t.Fatalf("unexpected INFO payload: %q", info)
	}
	writeRESP("GET", "session:admin")
	redisMintedTok := readRESPBulkOrSimple()
	if !strings.HasPrefix(redisMintedTok, "hlk_") {
		t.Fatalf("expected signed HoneyToken from Redis GET session:admin, got %q", redisMintedTok)
	}
	writeRESP("QUIT")
	if got := readRESPBulkOrSimple(); got != "+OK" {
		t.Fatalf("QUIT=%q, want +OK", got)
	}
	// Wait for server EOF so OnProbe has completed before proceeding.
	var eofBuf [1]byte
	_, _ = redisConn.Read(eofBuf[:])
	_ = redisConn.Close()

	// 3. Dial PostgreSQL decoy -> SSLRequest + StartupMessage + PasswordMessage + SELECT * FROM api_keys + Terminate.
	pgConn, err := net.DialTimeout("tcp", pgAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial pg decoy %s: %v", pgAddr, err)
	}
	_ = pgConn.SetDeadline(time.Now().Add(5 * time.Second))
	var sslReq [8]byte
	binary.BigEndian.PutUint32(sslReq[0:4], 8)
	binary.BigEndian.PutUint32(sslReq[4:8], pgdecoy.SSLRequestCode)
	if _, err := pgConn.Write(sslReq[:]); err != nil {
		t.Fatalf("pg write SSLRequest: %v", err)
	}
	var sslResp [1]byte
	if _, err := io.ReadFull(pgConn, sslResp[:]); err != nil || sslResp[0] != 'N' {
		t.Fatalf("pg SSLRequest resp=%q err=%v, want 'N'", sslResp[0], err)
	}
	var startupBody bytes.Buffer
	var proto [4]byte
	binary.BigEndian.PutUint32(proto[:], pgdecoy.ProtocolVersion30)
	startupBody.Write(proto[:])
	for _, s := range []string{"user", pgUser, "database", pgDB, "application_name", "cli-pg-e2e"} {
		startupBody.WriteString(s)
		startupBody.WriteByte(0)
	}
	startupBody.WriteByte(0)
	startupPkt := make([]byte, 4+startupBody.Len())
	binary.BigEndian.PutUint32(startupPkt[0:4], uint32(len(startupPkt)))
	copy(startupPkt[4:], startupBody.Bytes())
	if _, err := pgConn.Write(startupPkt); err != nil {
		t.Fatalf("pg write StartupMessage: %v", err)
	}
	readPGMsg := func() (byte, []byte) {
		t.Helper()
		var hdr [5]byte
		if _, err := io.ReadFull(pgConn, hdr[:]); err != nil {
			t.Fatalf("pg read msg header: %v", err)
		}
		n := binary.BigEndian.Uint32(hdr[1:5])
		pay := make([]byte, int(n)-4)
		if len(pay) > 0 {
			if _, err := io.ReadFull(pgConn, pay); err != nil {
				t.Fatalf("pg read msg payload: %v", err)
			}
		}
		return hdr[0], pay
	}
	if typ, pay := readPGMsg(); typ != 'R' || len(pay) != 4 || binary.BigEndian.Uint32(pay) != 3 {
		t.Fatalf("expected AuthCleartextPassword ('R', 3), got %q %x", typ, pay)
	}
	pwPayload := append([]byte(pgPass), 0)
	pwMsg := make([]byte, 5+len(pwPayload))
	pwMsg[0] = 'p'
	binary.BigEndian.PutUint32(pwMsg[1:5], uint32(4+len(pwPayload)))
	copy(pwMsg[5:], pwPayload)
	if _, err := pgConn.Write(pwMsg); err != nil {
		t.Fatalf("pg write PasswordMessage: %v", err)
	}
	for {
		typ, _ := readPGMsg()
		if typ == 'Z' {
			break
		}
	}
	qPayload := append([]byte("SELECT * FROM api_keys"), 0)
	qMsg := make([]byte, 5+len(qPayload))
	qMsg[0] = 'Q'
	binary.BigEndian.PutUint32(qMsg[1:5], uint32(4+len(qPayload)))
	copy(qMsg[5:], qPayload)
	if _, err := pgConn.Write(qMsg); err != nil {
		t.Fatalf("pg write Query: %v", err)
	}
	var pgMintedTok string
	for {
		typ, pay := readPGMsg()
		if typ == 'D' && pgMintedTok == "" && len(pay) >= 2 {
			cols := int(binary.BigEndian.Uint16(pay[0:2]))
			pos := 2
			for i := 0; i < cols && pos+4 <= len(pay); i++ {
				clen := int(int32(binary.BigEndian.Uint32(pay[pos : pos+4])))
				pos += 4
				if clen < 0 || pos+clen > len(pay) {
					break
				}
				val := string(pay[pos : pos+clen])
				pos += clen
				if strings.HasPrefix(val, "hlk_") {
					pgMintedTok = val
				}
			}
		}
		if typ == 'Z' {
			break
		}
	}
	if !strings.HasPrefix(pgMintedTok, "hlk_") {
		t.Fatalf("expected signed HoneyToken from PG api_keys, got %q", pgMintedTok)
	}
	var termMsg [5]byte
	termMsg[0] = 'X'
	binary.BigEndian.PutUint32(termMsg[1:5], 4)
	_, _ = pgConn.Write(termMsg[:])
	_, _ = pgConn.Read(eofBuf[:])
	_ = pgConn.Close()

	// 4. Redeem both Redis-minted and PG-minted HoneyTokens back against HTTP /api/v1/services (200 OK).
	for label, tok := range map[string]string{"redis": redisMintedTok, "pg": pgMintedTok} {
		req, _ := http.NewRequest(http.MethodGet, strings.TrimRight(targetURL, "/")+"/api/v1/services", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("redeem %s token on HTTP: %v", label, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("redeem %s token on HTTP: status=%d, want 200", label, resp.StatusCode)
		}
	}

	// 5. Scrape /control/metrics on loopback Console and verify Redis/PG probe & correlation metrics.
	mReq, _ := http.NewRequest(http.MethodGet, strings.TrimRight(observerBase, "/")+"/control/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer "+observerKey)
	mResp, err := client.Do(mReq)
	if err != nil {
		t.Fatalf("GET /control/metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /control/metrics status=%d", mResp.StatusCode)
	}
	mText := string(mBody)
	for _, want := range []string{
		"ouroboros_redis_probes_total 1\n",
		"ouroboros_pg_probes_total 1\n",
		`ouroboros_info{version="v3.2.0"`,
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 6. Graceful shutdown via context cancellation drains HTTP + Console + Redis + PG cleanly.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown of serve with Redis & PG decoys")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{`"v3.2.0"`, `"redis_decoy"`, `"pg_decoy"`} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
}
