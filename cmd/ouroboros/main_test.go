package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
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
	"github.com/chuali-zi/Ouroboros/internal/dnsdecoy"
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
		{"version", true, "Ouroboros v4.1.0"},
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
		{"serve -listen 127.0.0.1:0 -console off -dns-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -dns-listen localhost:5353", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -smtp-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -fed-listen 127.0.0.1:0", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -fed-peers http://127.0.0.1:8444", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -fed-key-file missing.key", false, ""},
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
		"-dns-listen", "127.0.0.1:0",
		"-smtp-listen", "127.0.0.1:0",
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
	for _, want := range []string{"Target:", "Observer (loopback-only):", "SSH Decoy:", "Redis Decoy:", "PostgreSQL Decoy:", "DNS Decoy:", "SMTP Decoy:", "Epoch MTD:", "Telemetry Log (OCSF):", "(HMAC-SHA256 signed)"} {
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
		`ouroboros_info{version="v4.1.0"`,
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
	for _, want := range []string{`"v4.1.0"`, `"redis_decoy"`, `"pg_decoy"`} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
}

func TestServeDNSDecoyLabyrinthAndSOCExportsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "v33-e2e.ocsf.jsonl")

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-dns-listen", "127.0.0.1:0",
			"-max-depth", "4",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, observerKey, dnsAddr string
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
				case strings.HasPrefix(line, "DNS Decoy: "):
					dnsAddr = strings.TrimSpace(strings.TrimPrefix(line, "DNS Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || observerKey == "" || dnsAddr == "" {
		cancel()
		t.Fatalf("failed to parse startup addresses:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	// 1. Fetch /.env and extract OOB_TELEMETRY_HOST.
	envResp, err := client.Get(base + "/.env")
	if err != nil {
		t.Fatalf("GET /.env: %v", err)
	}
	envBody, _ := io.ReadAll(envResp.Body)
	_ = envResp.Body.Close()
	if envResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.env status=%d", envResp.StatusCode)
	}
	var oobHost string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "OOB_TELEMETRY_HOST=") {
			oobHost = strings.TrimSpace(strings.TrimPrefix(line, "OOB_TELEMETRY_HOST="))
		}
	}
	if oobHost == "" || !strings.Contains(oobHost, ".oast.") {
		t.Fatalf("missing OOB_TELEMETRY_HOST in /.env:\n%s", string(envBody))
	}

	// 2. Send real UDP DNS TXT + A canary queries carrying OOB_TELEMETRY_HOST -> extract ChannelDNS=18 token.
	udpConn, err := net.DialTimeout("udp", dnsAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial UDP DNS decoy %s: %v", dnsAddr, err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))

	qname := "cli-e2e-dns." + oobHost
	txtPkt, err := dnsdecoy.BuildQueryPacket(0x4101, qname, dnsdecoy.TypeTXT)
	if err != nil {
		t.Fatalf("BuildQueryPacket TXT: %v", err)
	}
	if _, err := udpConn.Write(txtPkt); err != nil {
		t.Fatalf("UDP write TXT: %v", err)
	}
	respBuf := make([]byte, dnsdecoy.MaxResponseBytes)
	n, err := udpConn.Read(respBuf)
	if err != nil {
		t.Fatalf("UDP read TXT: %v", err)
	}
	hdr, _, answers, err := dnsdecoy.ParseResponse(respBuf[:n])
	if err != nil || hdr.RCode() != dnsdecoy.RCodeNoError || len(answers) != 1 {
		t.Fatalf("ParseResponse TXT: err=%v rcode=%d ans=%+v", err, hdr.RCode(), answers)
	}
	var dnsMintedTok string
	for _, part := range strings.Split(answers[0].Text, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "token=") {
			dnsMintedTok = strings.TrimPrefix(part, "token=")
		}
	}
	if !strings.HasPrefix(dnsMintedTok, "hlk_") {
		t.Fatalf("missing minted ChannelDNS token in TXT %q", answers[0].Text)
	}

	aPkt, err := dnsdecoy.BuildQueryPacket(0x4102, qname, dnsdecoy.TypeA)
	if err != nil {
		t.Fatalf("BuildQueryPacket A: %v", err)
	}
	if _, err := udpConn.Write(aPkt); err != nil {
		t.Fatalf("UDP write A: %v", err)
	}
	n, err = udpConn.Read(respBuf)
	if err != nil {
		t.Fatalf("UDP read A: %v", err)
	}
	hdrA, _, ansA, err := dnsdecoy.ParseResponse(respBuf[:n])
	if err != nil || hdrA.RCode() != dnsdecoy.RCodeNoError || len(ansA) != 1 || !strings.HasPrefix(ansA[0].Text, "198.51.100.") {
		t.Fatalf("ParseResponse A: err=%v rcode=%d ans=%+v", err, hdrA.RCode(), ansA)
	}

	// Redeem ChannelDNS=18 token back on HTTP /api/v1/services.
	dnsRedeemReq, _ := http.NewRequest(http.MethodGet, base+"/api/v1/services", nil)
	dnsRedeemReq.Header.Set("Authorization", "Bearer "+dnsMintedTok)
	dnsRedeemResp, err := client.Do(dnsRedeemReq)
	if err != nil || dnsRedeemResp.StatusCode != http.StatusOK {
		t.Fatalf("redeem ChannelDNS token on HTTP: err=%v resp=%v", err, dnsRedeemResp)
	}
	_ = dnsRedeemResp.Body.Close()

	// 3. Exercise Deep Git Recon + Cyclic S3 XML pagination across max_depth=4 + S3 object token redemption.
	gitResp, err := client.Get(base + "/.git/COMMIT_EDITMSG")
	if err != nil || gitResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.git/COMMIT_EDITMSG: err=%v resp=%v", err, gitResp)
	}
	gitBody, _ := io.ReadAll(gitResp.Body)
	_ = gitResp.Body.Close()
	if !strings.Contains(string(gitBody), "Temporary Exchange Token: hlk_") {
		t.Fatalf("unexpected /.git/COMMIT_EDITMSG:\n%s", string(gitBody))
	}

	type s3ListDoc struct {
		IsTruncated           bool   `xml:"IsTruncated"`
		NextContinuationToken string `xml:"NextContinuationToken"`
	}
	cursor := ""
	for page := 0; page < 5; page++ {
		u := base + "/s3/helios-ops-vault-prod-01?list-type=2"
		if cursor != "" {
			u += "&continuation-token=" + url.QueryEscape(cursor)
		}
		resp, err := client.Get(u)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("S3 list page %d: err=%v resp=%v", page, err, resp)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var doc s3ListDoc
		if err := xml.Unmarshal(body, &doc); err != nil || !doc.IsTruncated || doc.NextContinuationToken == "" {
			t.Fatalf("S3 list page %d invalid XML: err=%v doc=%+v", page, err, doc)
		}
		cursor = doc.NextContinuationToken
	}
	tfResp, err := client.Get(base + "/s3/helios-ops-vault-prod-01/terraform.tfstate")
	if err != nil || tfResp.StatusCode != http.StatusOK {
		t.Fatalf("GET S3 terraform.tfstate: err=%v resp=%v", err, tfResp)
	}
	tfBody, _ := io.ReadAll(tfResp.Body)
	_ = tfResp.Body.Close()
	var tfDoc struct {
		Outputs struct {
			VaultBootstrapToken struct {
				Value string `json:"value"`
			} `json:"vault_bootstrap_token"`
		} `json:"outputs"`
	}
	if err := json.Unmarshal(tfBody, &tfDoc); err != nil || !strings.HasPrefix(tfDoc.Outputs.VaultBootstrapToken.Value, "hlk_") {
		t.Fatalf("invalid S3 terraform.tfstate: err=%v body=%s", err, string(tfBody))
	}

	// 4. Verify Console /control/metrics (50 families) + /control/export/{sigma,iocs.json,iocs.csv}.
	consoleGet := func(path, ifNoneMatch string) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, obsBase+path, nil)
		req.Header.Set("Authorization", "Bearer "+observerKey)
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, body
	}

	mResp, mBody := consoleGet("/control/metrics", "")
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /control/metrics status=%d", mResp.StatusCode)
	}
	mText := string(mBody)
	typeLines := 0
	for _, line := range strings.Split(mText, "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			typeLines++
		}
	}
	if typeLines != 50 {
		t.Fatalf("OpenMetrics family count=%d, want 50", typeLines)
	}
	for _, want := range []string{
		"ouroboros_dns_probes_total 2\n",
		`ouroboros_info{version="v4.1.0"`,
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q", want)
		}
	}

	sigResp, sigBody := consoleGet("/control/export/sigma", "")
	if sigResp.StatusCode != http.StatusOK || !strings.Contains(sigResp.Header.Get("Content-Type"), "application/yaml") || !strings.Contains(string(sigBody), `"hlk_"`) {
		t.Fatalf("GET /control/export/sigma failed: status=%d ct=%q", sigResp.StatusCode, sigResp.Header.Get("Content-Type"))
	}
	sig304, _ := consoleGet("/control/export/sigma", sigResp.Header.Get("ETag"))
	if sig304.StatusCode != http.StatusNotModified {
		t.Fatalf("GET /control/export/sigma conditional status=%d, want 304", sig304.StatusCode)
	}

	iocJSONResp, iocJSONBody := consoleGet("/control/export/iocs.json", "")
	if iocJSONResp.StatusCode != http.StatusOK || !strings.Contains(string(iocJSONBody), `"ouroboros-ioc-v1"`) || !strings.Contains(string(iocJSONBody), `"dns_canary"`) {
		t.Fatalf("GET /control/export/iocs.json failed: status=%d body=%s", iocJSONResp.StatusCode, string(iocJSONBody))
	}

	iocCSVResp, iocCSVBody := consoleGet("/control/export/iocs.csv", "")
	if iocCSVResp.StatusCode != http.StatusOK || !strings.HasPrefix(string(iocCSVBody), "type,value,campaign_id,") || !strings.Contains(string(iocCSVBody), "dns_canary") {
		t.Fatalf("GET /control/export/iocs.csv failed: status=%d body=%s", iocCSVResp.StatusCode, string(iocCSVBody))
	}

	// 5. Graceful shutdown drains HTTP + Console + UDP DNS cleanly and flushes OCSF log.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with DNS decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{`"v4.1.0"`, `"dns_decoy"`, `"labyrinth_git"`, `"labyrinth_s3_list"`} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
}

func TestServeSMTPDecoyEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "smtp-e2e.ocsf.jsonl")

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-smtp-listen", "127.0.0.1:0",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, observerKey, smtpAddr string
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
				case strings.HasPrefix(line, "SMTP Decoy: "):
					smtpAddr = strings.TrimSpace(strings.TrimPrefix(line, "SMTP Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || observerKey == "" || smtpAddr == "" {
		cancel()
		t.Fatalf("failed to parse startup addresses:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	// 1. Fetch /.env and extract SMTP_URL HoneyToken credentials.
	envResp, err := client.Get(base + "/.env")
	if err != nil {
		t.Fatalf("GET /.env: %v", err)
	}
	envBody, _ := io.ReadAll(envResp.Body)
	_ = envResp.Body.Close()
	if envResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.env status=%d", envResp.StatusCode)
	}
	var smtpUser, smtpPass string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "SMTP_URL=") {
			u, err := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "SMTP_URL=")))
			if err != nil || u.User == nil {
				t.Fatalf("parse SMTP_URL: %v (%s)", err, line)
			}
			smtpUser = u.User.Username()
			smtpPass, _ = u.User.Password()
		}
	}
	if smtpUser == "" || !strings.HasPrefix(smtpPass, "hlk_") {
		t.Fatalf("missing SMTP_URL credentials in /.env:\n%s", string(envBody))
	}

	// 2. Dial TCP ESMTP decoy -> EHLO -> AUTH PLAIN -> VRFY -> MAIL -> RCPT -> DATA -> QUIT -> wait EOF.
	smtpConn, err := net.DialTimeout("tcp", smtpAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial SMTP decoy %s: %v", smtpAddr, err)
	}
	_ = smtpConn.SetDeadline(time.Now().Add(5 * time.Second))
	sbr := bufio.NewReader(smtpConn)
	readSMTPReply := func() (int, string) {
		t.Helper()
		var lines []string
		for {
			line, err := sbr.ReadString('\n')
			if err != nil {
				t.Fatalf("read SMTP reply: %v", err)
			}
			line = strings.TrimRight(line, "\r\n")
			if len(line) < 3 {
				t.Fatalf("short SMTP reply line %q", line)
			}
			code, err := strconv.Atoi(line[:3])
			if err != nil {
				t.Fatalf("invalid SMTP code in %q: %v", line, err)
			}
			lines = append(lines, line)
			if len(line) == 3 || line[3] == ' ' {
				return code, strings.Join(lines, "\n")
			}
		}
	}
	sendSMTP := func(cmd string) {
		t.Helper()
		if _, err := smtpConn.Write([]byte(cmd)); err != nil {
			t.Fatalf("write SMTP %q: %v", cmd, err)
		}
	}

	if code, msg := readSMTPReply(); code != 220 || !strings.Contains(msg, "ESMTP") {
		t.Fatalf("unexpected 220 greeting: code=%d msg=%q", code, msg)
	}
	sendSMTP("EHLO cli-smtp-e2e.internal\r\n")
	if code, msg := readSMTPReply(); code != 250 || !strings.Contains(msg, "AUTH PLAIN LOGIN") || !strings.Contains(msg, "VRFY") {
		t.Fatalf("unexpected EHLO reply: code=%d msg=%q", code, msg)
	}
	plainB64 := base64.StdEncoding.EncodeToString([]byte("\x00" + smtpUser + "\x00" + smtpPass))
	sendSMTP("AUTH PLAIN " + plainB64 + "\r\n")
	if code, msg := readSMTPReply(); code != 235 {
		t.Fatalf("unexpected AUTH PLAIN reply: code=%d msg=%q", code, msg)
	}
	sendSMTP("VRFY ops-audit\r\n")
	codeV, msgV := readSMTPReply()
	if codeV != 250 || !strings.Contains(msgV, "[relay-key=hlk_") {
		t.Fatalf("unexpected VRFY reply: code=%d msg=%q", codeV, msgV)
	}
	_, afterKey, ok := strings.Cut(msgV, "[relay-key=")
	if !ok {
		t.Fatalf("missing [relay-key=] in VRFY reply %q", msgV)
	}
	smtpMintedTok, _, ok := strings.Cut(afterKey, "]")
	if !ok || !strings.HasPrefix(smtpMintedTok, "hlk_") {
		t.Fatalf("failed to extract ChannelSMTP token from %q", msgV)
	}

	sendSMTP("MAIL FROM:<" + smtpUser + "@helios-ops.internal>\r\n")
	if code, msg := readSMTPReply(); code != 250 {
		t.Fatalf("unexpected MAIL FROM reply: code=%d msg=%q", code, msg)
	}
	sendSMTP("RCPT TO:<ops-audit@helios-ops.internal>\r\n")
	if code, msg := readSMTPReply(); code != 250 {
		t.Fatalf("unexpected RCPT TO reply: code=%d msg=%q", code, msg)
	}
	sendSMTP("DATA\r\n")
	if code, msg := readSMTPReply(); code != 354 {
		t.Fatalf("unexpected DATA reply: code=%d msg=%q", code, msg)
	}
	sendSMTP("Subject: Staging Key Sync\r\nFrom: ops@helios-ops.internal\r\n\r\nsynthetic blackhole test payload\r\n.\r\n")
	if code, msg := readSMTPReply(); code != 250 || !strings.Contains(msg, "queued as ") {
		t.Fatalf("unexpected DATA end reply: code=%d msg=%q", code, msg)
	}
	sendSMTP("QUIT\r\n")
	if code, msg := readSMTPReply(); code != 221 {
		t.Fatalf("unexpected QUIT reply: code=%d msg=%q", code, msg)
	}
	// Wait for server EOF so OnProbe (RecordSMTPProbe) completes before inspecting Console metrics.
	var eofBuf [1]byte
	_, _ = smtpConn.Read(eofBuf[:])
	_ = smtpConn.Close()

	// 3. Redeem ChannelSMTP=22 token back against HTTP /api/v1/services -> 200 OK.
	redeemReq, _ := http.NewRequest(http.MethodGet, base+"/api/v1/services", nil)
	redeemReq.Header.Set("Authorization", "Bearer "+smtpMintedTok)
	redeemResp, err := client.Do(redeemReq)
	if err != nil {
		t.Fatalf("redeem ChannelSMTP token on HTTP: %v", err)
	}
	_, _ = io.Copy(io.Discard, redeemResp.Body)
	_ = redeemResp.Body.Close()
	if redeemResp.StatusCode != http.StatusOK {
		t.Fatalf("redeem ChannelSMTP token status=%d, want 200", redeemResp.StatusCode)
	}

	// 4. Verify Console /control/metrics exposes 50 families and ouroboros_smtp_probes_total == 1.
	mReq, _ := http.NewRequest(http.MethodGet, obsBase+"/control/metrics", nil)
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
	typeLines := 0
	for _, line := range strings.Split(mText, "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			typeLines++
		}
	}
	if typeLines != 50 {
		t.Fatalf("OpenMetrics family count=%d, want 50", typeLines)
	}
	for _, want := range []string{
		"ouroboros_smtp_probes_total 1\n",
		`ouroboros_info{version="v4.1.0"`,
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 5. Graceful shutdown drains HTTP + Console + SMTP cleanly and flushes OCSF v4.1.0 log.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with SMTP decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{`"v4.1.0"`, `"smtp_decoy"`, `"/smtp/data"`, `"SMTP"`} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
}

func TestServeTwoNodeHMACFederationEndToEnd(t *testing.T) {
	dir := t.TempDir()
	const sharedSecret = "fed_shared_secret_never_print_0123456789abcd"
	fedKeyFile := filepath.Join(dir, "fed.key")
	if err := os.WriteFile(fedKeyFile, []byte(sharedSecret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Start Node B (receiver with -fed-listen and loopback Console).
	var outB syncBuffer
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	doneB := make(chan error, 1)
	go func() {
		doneB <- run(ctxB, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-fed-listen", "127.0.0.1:0",
			"-fed-key-file", fedKeyFile,
			"-node-id", "node-b",
			"-delay-min", "0s",
			"-delay-max", "0s",
		}, &outB)
	}()

	var obsBaseB, obsKeyB, fedAddrB string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := outB.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					obs := strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): "))
					obsBaseB, obsKeyB, _ = strings.Cut(obs, "#key=")
				case strings.HasPrefix(line, "Federation: "):
					for _, fld := range strings.Fields(strings.TrimPrefix(line, "Federation: ")) {
						if strings.HasPrefix(fld, "listen=") {
							fedAddrB = strings.TrimPrefix(fld, "listen=")
						}
					}
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if obsBaseB == "" || obsKeyB == "" || fedAddrB == "" || fedAddrB == "off" {
		cancelB()
		t.Fatalf("failed to parse Node B addresses:\n%s", outB.String())
	}
	if strings.Contains(outB.String(), sharedSecret) {
		t.Fatalf("Node B leaked federation shared secret in startup log:\n%s", outB.String())
	}

	// Start Node A (sender with -fed-peers pointing to Node B).
	var outA syncBuffer
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	doneA := make(chan error, 1)
	go func() {
		doneA <- run(ctxA, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-console", "off",
			"-trust-proxy",
			"-fed-peers", "http://" + fedAddrB + "/federation/ingest",
			"-fed-key-file", fedKeyFile,
			"-node-id", "node-a",
			"-delay-min", "0s",
			"-delay-max", "0s",
		}, &outA)
	}()

	var targetA string
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := outA.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				if strings.HasPrefix(line, "Target: ") {
					targetA = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetA == "" {
		cancelA()
		cancelB()
		t.Fatalf("failed to parse Node A target:\n%s", outA.String())
	}
	if strings.Contains(outA.String(), sharedSecret) {
		t.Fatalf("Node A leaked federation shared secret in startup log:\n%s", outA.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}

	// Worker 1 hits Node A /.env -> mints BOOTSTRAP_TOKEN.
	req1, _ := http.NewRequest(http.MethodGet, strings.TrimRight(targetA, "/")+"/.env", nil)
	req1.Header.Set("X-Forwarded-For", "198.51.100.71")
	req1.Header.Set("User-Agent", "fed-e2e-w1/1.0")
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("Node A GET /.env: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("Node A GET /.env status=%d", resp1.StatusCode)
	}
	var bootTok string
	for _, line := range strings.Split(string(body1), "\n") {
		if strings.HasPrefix(line, "BOOTSTRAP_TOKEN=") {
			bootTok = strings.TrimSpace(strings.TrimPrefix(line, "BOOTSTRAP_TOKEN="))
			break
		}
	}
	if bootTok == "" {
		t.Fatalf("missing BOOTSTRAP_TOKEN in Node A /.env:\n%s", string(body1))
	}

	// Worker 2 (distinct IP+UA, zero cookies) redeems token on Node A /api/v1/auth/exchange -> L4 verdict -> pushed to Node B.
	req2, _ := http.NewRequest(http.MethodPost, strings.TrimRight(targetA, "/")+"/api/v1/auth/exchange", strings.NewReader(`{}`))
	req2.Header.Set("X-Forwarded-For", "203.0.113.72")
	req2.Header.Set("User-Agent", "fed-e2e-w2/1.0")
	req2.Header.Set("Authorization", "Bearer "+bootTok)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("Node A POST /api/v1/auth/exchange: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("Node A exchange status=%d", resp2.StatusCode)
	}

	// Poll Node B Console /control/verdict?ip=203.0.113.72 until federated L4 verdict arrives.
	var gotVerdict struct {
		IP              string `json:"ip"`
		Found           bool   `json:"found"`
		RecommendedTier string `json:"recommended_tier"`
		Action          string `json:"action"`
		Federated       bool   `json:"federated"`
		OriginNodeID    string `json:"origin_node_id"`
	}
	pollDeadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(pollDeadline) {
		vReq, _ := http.NewRequest(http.MethodGet, strings.TrimRight(obsBaseB, "/")+"/control/verdict?ip=203.0.113.72", nil)
		vReq.Header.Set("Authorization", "Bearer "+obsKeyB)
		vResp, err := client.Do(vReq)
		if err == nil {
			vBody, _ := io.ReadAll(vResp.Body)
			_ = vResp.Body.Close()
			if vResp.StatusCode == http.StatusOK {
				_ = json.Unmarshal(vBody, &gotVerdict)
				if gotVerdict.Found && gotVerdict.Federated && gotVerdict.RecommendedTier == "L4" {
					break
				}
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !gotVerdict.Found || !gotVerdict.Federated || gotVerdict.RecommendedTier != "L4" || gotVerdict.Action != "contain" || gotVerdict.OriginNodeID != "node-a" {
		t.Fatalf("Node B did not receive federated L4 verdict from Node A: %+v", gotVerdict)
	}

	// Verify Node B /control/metrics shows ouroboros_federation_verdicts_ingested_total >= 1.
	mReq, _ := http.NewRequest(http.MethodGet, strings.TrimRight(obsBaseB, "/")+"/control/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer "+obsKeyB)
	mResp, err := client.Do(mReq)
	if err != nil {
		t.Fatalf("Node B GET /control/metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("Node B metrics status=%d", mResp.StatusCode)
	}
	var fedIngested uint64
	for _, line := range strings.Split(string(mBody), "\n") {
		if strings.HasPrefix(line, "ouroboros_federation_verdicts_ingested_total ") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "ouroboros_federation_verdicts_ingested_total "))
			fedIngested, _ = strconv.ParseUint(val, 10, 64)
		}
	}
	if fedIngested < 1 {
		t.Fatalf("expected Node B ouroboros_federation_verdicts_ingested_total >= 1, got %d:\n%s", fedIngested, string(mBody))
	}

	// Graceful shutdown of both nodes.
	cancelA()
	cancelB()
	for name, ch := range map[string]chan error{"node-a": doneA, "node-b": doneB} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s returned error on shutdown: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s timed out on shutdown", name)
		}
	}
}

func TestForensicsSubcommandFormatsAndExitCodes(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "telemetry.jsonl")
	sampleLog := strings.Join([]string{
		`{"record_type":"event","event":{"seq":1,"at":"2026-12-30T10:00:00Z","campaign_id":"aabbccddeeff","worker_id":"w1","ip":"198.51.100.10","user_agent":"curl/8.7","method":"GET","path":"/.env","route_kind":"recon_env","depth":0,"status":200,"latency_ms":5,"bytes":256,"honeytoken_id":"ht-aabbccdd-0001","token_action":"issued","signals":["recon_lure_hit","honeytoken_issued"]}}`,
		`{"record_type":"signal","signal":{"seq":1,"event_seq":1,"at":"2026-12-30T10:00:00Z","campaign_id":"aabbccddeeff","worker_id":"w1","ip":"198.51.100.10","rule":"recon_lure_hit","severity":"low","summary":"hit /.env","depth":0,"elapsed_ms":0}}`,
		`{"record_type":"event","event":{"seq":2,"at":"2026-12-30T10:00:05Z","campaign_id":"aabbccddeeff","worker_id":"w2","ip":"203.0.113.20","user_agent":"httpx/0.27","method":"POST","path":"/v1/chat/completions","route_kind":"ai_gateway_chat","depth":1,"status":200,"latency_ms":12,"bytes":1024,"honeytoken_id":"ht-aabbccdd-0001","token_action":"redeemed","signals":["honeytoken_redeemed","multi_worker_correlation"]}}`,
		`{"record_type":"signal","signal":{"seq":2,"event_seq":2,"at":"2026-12-30T10:00:05Z","campaign_id":"aabbccddeeff","worker_id":"w2","ip":"203.0.113.20","rule":"multi_worker_correlation","severity":"critical","summary":"cross worker token","honeytoken_id":"ht-aabbccdd-0001","depth":1,"elapsed_ms":5000}}`,
		`{"class_uid":2004,"category_uid":2,"type_uid":200401,"activity_id":1,"severity_id":4,"time":1798624810000,"message":"SSH /ssh/kexinit -> 200 (ssh_decoy)","metadata":{"version":"1.1.0","product":{"name":"Ouroboros","vendor_name":"Ouroboros","version":"v4.0.0"}},"finding_info":{"uid":"evt-aabbccddeeff-3","title":"Ouroboros Decoy Event: ssh_decoy","types":["ssh_decoy"],"created_time":1798624810000},"src_endpoint":{"ip":"198.51.100.10"},"unmapped":{"record_type":"event","campaign_id":"aabbccddeeff","worker_id":"w3","rule":"ssh_decoy","severity":"info","path":"/ssh/kexinit","depth":1,"method":"SSH","status":200}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(sampleLog), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. All 4 formats to stdout (-out -) -> exit code 0.
	formatCases := []struct {
		format  string
		mustSee []string
	}{
		{"markdown", []string{"# Ouroboros 离线战役取证与 ADCR 复盘报告", "aabbccddeeff", "T1552.001"}},
		{"json", []string{`"schema_version": "ouroboros-forensics-v1"`, `"aabbccddeeff"`, `"campaigns_total": 1`}},
		{"sigma", []string{"title:", "detection:", "198.51.100.10"}},
		{"iocs-csv", []string{"type,value,campaign_id", "198.51.100.10", "203.0.113.20"}},
	}
	for _, tc := range formatCases {
		var out bytes.Buffer
		err := runWithInput(context.Background(), []string{"forensics", "-in", logPath, "-format", tc.format, "-out", "-"}, nil, &out)
		if code := exitCodeOf(err); code != 0 {
			t.Fatalf("forensics format=%s stdout exit=%d err=%v", tc.format, code, err)
		}
		for _, want := range tc.mustSee {
			if !strings.Contains(out.String(), want) {
				t.Errorf("forensics format=%s missing %q:\n%s", tc.format, want, out.String())
			}
		}

		// Write to file (atomic 0644).
		outFile := filepath.Join(dir, "report."+tc.format)
		out.Reset()
		err = runWithInput(context.Background(), []string{"forensics", "-in", logPath, "-format", tc.format, "-out", outFile}, nil, &out)
		if code := exitCodeOf(err); code != 0 {
			t.Fatalf("forensics format=%s file exit=%d err=%v", tc.format, code, err)
		}
		info, statErr := os.Stat(outFile)
		if statErr != nil {
			t.Fatalf("stat %s: %v", outFile, statErr)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0644 {
			t.Errorf("file %s mode=%o, want 0644", outFile, info.Mode().Perm())
		}
		fileData, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range tc.mustSee {
			if !strings.Contains(string(fileData), want) {
				t.Errorf("forensics file format=%s missing %q", tc.format, want)
			}
		}
	}

	// 2. Stdin input (-in -) -> exit code 0.
	var stdinOut bytes.Buffer
	err := runWithInput(context.Background(), []string{"forensics", "-in", "-", "-format", "json"}, strings.NewReader(sampleLog), &stdinOut)
	if code := exitCodeOf(err); code != 0 || !strings.Contains(stdinOut.String(), `"ouroboros-forensics-v1"`) {
		t.Fatalf("forensics stdin failed: code=%d err=%v out=%s", code, err, stdinOut.String())
	}

	// 3. Usage/format errors -> exit code 2.
	for _, badArgs := range [][]string{
		{"forensics"},
		{"forensics", "-in", logPath, "-format", "xml"},
		{"forensics", "-in", logPath, "-out", ""},
		{"forensics", "-in", logPath, "extra-arg"},
		{"forensics", "-unknown-flag"},
	} {
		var buf bytes.Buffer
		err := runWithInput(context.Background(), badArgs, nil, &buf)
		if code := exitCodeOf(err); code != 2 {
			t.Errorf("args=%v: got exit %d (err=%v), want 2", badArgs, code, err)
		}
	}

	// 4. Missing file / symlink input / symlink output -> exit code 1.
	var errOut bytes.Buffer
	err = runWithInput(context.Background(), []string{"forensics", "-in", filepath.Join(dir, "missing.jsonl")}, nil, &errOut)
	if code := exitCodeOf(err); code != 1 {
		t.Fatalf("missing file: got exit %d (err=%v), want 1", code, err)
	}
	if runtime.GOOS != "windows" {
		inLink := filepath.Join(dir, "in-link.jsonl")
		if err := os.Symlink(logPath, inLink); err != nil {
			t.Fatal(err)
		}
		err = runWithInput(context.Background(), []string{"forensics", "-in", inLink}, nil, &errOut)
		if code := exitCodeOf(err); code != 1 {
			t.Fatalf("symlink input: got exit %d (err=%v), want 1", code, err)
		}

		outTarget := filepath.Join(dir, "real-out.md")
		_ = os.WriteFile(outTarget, []byte("keep"), 0644)
		outLink := filepath.Join(dir, "out-link.md")
		if err := os.Symlink(outTarget, outLink); err != nil {
			t.Fatal(err)
		}
		err = runWithInput(context.Background(), []string{"forensics", "-in", logPath, "-out", outLink}, nil, &errOut)
		if code := exitCodeOf(err); code != 1 {
			t.Fatalf("symlink output: got exit %d (err=%v), want 1", code, err)
		}
	}
}
