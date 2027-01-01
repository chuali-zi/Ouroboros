package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/amqpdecoy"
	"github.com/chuali-zi/Ouroboros/internal/bridge"
	"github.com/chuali-zi/Ouroboros/internal/bundle"
	"github.com/chuali-zi/Ouroboros/internal/canary"
	"github.com/chuali-zi/Ouroboros/internal/console"
	"github.com/chuali-zi/Ouroboros/internal/dnsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/doctor"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/federation"
	"github.com/chuali-zi/Ouroboros/internal/forensics"
	"github.com/chuali-zi/Ouroboros/internal/grpcdecoy"
	"github.com/chuali-zi/Ouroboros/internal/kafkadecoy"
	"github.com/chuali-zi/Ouroboros/internal/ldapdecoy"
	"github.com/chuali-zi/Ouroboros/internal/modbusdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mongodecoy"
	"github.com/chuali-zi/Ouroboros/internal/mqttdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mysqldecoy"
	"github.com/chuali-zi/Ouroboros/internal/natsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/pgdecoy"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/siem"
	"github.com/chuali-zi/Ouroboros/internal/site"
	"github.com/chuali-zi/Ouroboros/internal/socksdecoy"
	"github.com/chuali-zi/Ouroboros/internal/tlsfp"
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
		{"help", true, `[-grpc-listen ""]`},
		{"help", true, `[-mqtt-listen ""]`},
		{"help", true, `[-socks-listen ""]`},
		{"help", true, `[-mongo-listen ""]`},
		{"help", true, `[-kafka-listen ""]`},
		{"help", true, `[-nats-listen ""]`},
		{"help", true, `[-modbus-listen ""]`},
		{"help", true, `[-canary-key-file ""]`},
		{"help", true, `[-siem-format ""]`},
		{"help", true, `[-evidence-key-file ""]`},
		{"help", true, "timeline|timeline-json|sarif|attack-navigator|cef|syslog|splunk-hec|ecs|bundle"},
		{"help", true, "ouroboros verify-evidence -bundle"},
		{"version", true, "Ouroboros v8.1.0"},
		{"check", true, "Helios Cloud Ops"},
		{"check -modbus-listen 127.0.0.1:1502", true, "Ouroboros v8.1.0"},
		{"check -modbus-listen :1502", true, "Ouroboros v8.1.0"},
		{"check -modbus-listen invalid-addr", false, ""},
		{"check -modbus-listen localhost:502", false, ""},
		{"check -campaigns 512 -max-depth 32 -events 1024 -idle 120 -lifetime 600 -delay-min 50ms -delay-max 200ms -trust-proxy -log-format ocsf -epoch-interval 5m -epoch-grace 3", true, "epoch=5m0s grace=3"},
		{"check -webhook https://soc.internal/hooks/ouroboros -webhook-secret super-secret-not-echoed", true, "campaigns=256"},
		{"check -epoch-interval 30s", false, ""},
		{"check -epoch-interval 5m -epoch-grace 0", false, ""},
		{"check -epoch-interval 5m -epoch-grace 7", false, ""},
		{"check -log-format xml", false, ""},
		{"check -log-max-bytes 1024", false, ""},
		{"check -log - -log-max-bytes 1024", false, ""},
		{"check -log-max-bytes -1", false, ""},
		{"check -log-max-backups 17", false, ""},
		{"check -webhook ftp://invalid.example", false, ""},
		{"check -campaigns 0", false, ""},
		{"check -max-depth 3", false, ""},
		{"check -events 16", false, ""},
		{"check -delay-min 2s -delay-max 1s", false, ""},
		{"serve -console off -key-file missing -listen 127.0.0.1:0", false, ""},
		{"serve -console 0.0.0.0:0 -listen 127.0.0.1:0", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -tls-listen 127.0.0.1:0 -tls-cert only-cert.pem", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -tls-listen 127.0.0.1:0 -tls-key only-key.pem", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -tls-cert a.pem -tls-key b.pem", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -tls-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -ssh-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -redis-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -pg-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -mysql-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -dns-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -dns-listen localhost:5353", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -smtp-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -amqp-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -grpc-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -mqtt-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -socks-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -mongo-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -kafka-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -nats-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -modbus-listen invalid-addr", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -fed-listen 127.0.0.1:0", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -fed-peers http://127.0.0.1:8444", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -fed-key-file missing.key", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -bundle-key-file missing.key", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -bundle-file missing.bundle.json", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -canary-key-file missing-canary.key", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -siem-format ecs", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -siem-url file:///tmp/siem.ndjson", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -siem-token-file missing.tok", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -siem-index main", false, ""},
		{"serve -listen 127.0.0.1:0 -console off -evidence-key-file missing.key", false, ""},
		{"verify-evidence", false, ""},
		{"doctor", false, ""},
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

	// Verify subcommand -h help texts document -kafka-listen (:9092), -nats-listen (:4222), -modbus-listen (:502), doctor (78), and forensics -format sarif / attack-navigator.
	var serveHelp bytes.Buffer
	if code := exitCodeOf(run(context.Background(), []string{"serve", "-h"}, &serveHelp)); code != 0 ||
		!strings.Contains(serveHelp.String(), "-kafka-listen") || !strings.Contains(serveHelp.String(), ":9092") ||
		!strings.Contains(serveHelp.String(), "-nats-listen") || !strings.Contains(serveHelp.String(), ":4222") ||
		!strings.Contains(serveHelp.String(), "-modbus-listen") || !strings.Contains(serveHelp.String(), ":502") {
		t.Fatalf("serve -h missing -kafka-listen/:9092, -nats-listen/:4222, or -modbus-listen/:502: code=%d out=%s", code, serveHelp.String())
	}
	var checkHelp bytes.Buffer
	if code := exitCodeOf(run(context.Background(), []string{"check", "-h"}, &checkHelp)); code != 0 ||
		!strings.Contains(checkHelp.String(), "-modbus-listen") || !strings.Contains(checkHelp.String(), ":502") {
		t.Fatalf("check -h missing -modbus-listen/:502: code=%d out=%s", code, checkHelp.String())
	}
	var docHelp bytes.Buffer
	if code := exitCodeOf(run(context.Background(), []string{"doctor", "-h"}, &docHelp)); code != 0 ||
		!strings.Contains(docHelp.String(), "78 Core OpenMetrics") {
		t.Fatalf("doctor -h missing 78 Core OpenMetrics mention: code=%d out=%s", code, docHelp.String())
	}
	var forenHelp bytes.Buffer
	if code := exitCodeOf(run(context.Background(), []string{"forensics", "-h"}, &forenHelp)); code != 0 ||
		!strings.Contains(forenHelp.String(), "sarif") || !strings.Contains(forenHelp.String(), "attack-navigator") {
		t.Fatalf("forensics -h missing sarif or attack-navigator format: code=%d out=%s", code, forenHelp.String())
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
		"-amqp-listen", "127.0.0.1:0",
		"-grpc-listen", "127.0.0.1:0",
		"-mqtt-listen", "127.0.0.1:0",
		"-socks-listen", "127.0.0.1:0",
		"-mongo-listen", "127.0.0.1:0",
		"-kafka-listen", "127.0.0.1:0",
		"-nats-listen", "127.0.0.1:0",
		"-modbus-listen", "127.0.0.1:0",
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
	for _, want := range []string{"Target:", "Observer (loopback-only):", "SSH Decoy:", "Redis Decoy:", "PostgreSQL Decoy:", "DNS Decoy:", "SMTP Decoy:", "AMQP Decoy:", "gRPC Decoy:", "MQTT Decoy:", "SOCKS5 Decoy:", "MongoDB Decoy:", "Kafka Decoy:", "NATS Decoy:", "Modbus-TCP Decoy: modbus://", "Epoch MTD:", "Telemetry Log (OCSF):", "(HMAC-SHA256 signed)"} {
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

func isTestB64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

// scrubRandomTokensForOpSecCheck strips ONLY validated random cryptographic
// token bytes — the 3rd HMAC signature segment of HS256 JWTs (while decoding
// JWT header and payload JSON so any OpSec marker inside claims is still
// caught) and the 24+ base64url bytes following a non-"hlk" custom scenario
// "<tokenPrefix>_" prefix (including "ak_<tokenPrefix>_"). This eliminates
// random base64url false positives on the 3-char "hlk" substring check while
// keeping strict OpSec enforcement over all deterministic text and prefixes.
func scrubRandomTokensForOpSecCheck(s, tokenPrefix string) string {
	var jwtOut strings.Builder
	jwtOut.Grow(len(s))
	for i := 0; i < len(s); {
		if i+10 < len(s) && s[i:i+3] == "eyJ" && (i == 0 || !isTestB64URLChar(s[i-1])) {
			j := i
			for j < len(s) && isTestB64URLChar(s[j]) {
				j++
			}
			if j < len(s) && s[j] == '.' && j+4 < len(s) && s[j+1:j+4] == "eyJ" {
				k := j + 1
				for k < len(s) && isTestB64URLChar(s[k]) {
					k++
				}
				if k < len(s) && s[k] == '.' {
					m := k + 1
					for m < len(s) && isTestB64URLChar(s[m]) {
						m++
					}
					if m-(k+1) >= 16 {
						hdrRaw, err1 := base64.RawURLEncoding.DecodeString(s[i:j])
						payRaw, err2 := base64.RawURLEncoding.DecodeString(s[j+1 : k])
						if err1 == nil && err2 == nil {
							jwtOut.Write(hdrRaw)
							jwtOut.WriteByte(' ')
							jwtOut.Write(payRaw)
							i = m
							continue
						}
					}
				}
			}
		}
		jwtOut.WriteByte(s[i])
		i++
	}
	res := jwtOut.String()

	if tokenPrefix == "" || strings.EqualFold(tokenPrefix, "hlk") {
		return res
	}
	needle := tokenPrefix + "_"
	var out strings.Builder
	out.Grow(len(res))
	for i := 0; i < len(res); {
		if strings.HasPrefix(res[i:], needle) {
			validBoundary := i == 0 ||
				!isTestB64URLChar(res[i-1]) ||
				(i >= 3 && res[i-3:i] == "ak_" && (i == 3 || !isTestB64URLChar(res[i-4])))
			if validBoundary {
				j := i + len(needle)
				for j < len(res) && isTestB64URLChar(res[j]) {
					j++
				}
				if j-(i+len(needle)) >= 24 {
					out.WriteString(needle)
					out.WriteString("[TOKEN]")
					i = j
					continue
				}
			}
		}
		out.WriteByte(res[i])
		i++
	}
	return out.String()
}

func assertNoOpSecLeak(t *testing.T, tokenPrefix, label, s string) {
	t.Helper()
	scrubbed := scrubRandomTokensForOpSecCheck(s, tokenPrefix)
	low := strings.ToLower(scrubbed)
	for _, bad := range []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"} {
		if strings.Contains(low, bad) {
			t.Fatalf("%s leaked forbidden OpSec marker %q: %s", label, bad, s)
		}
	}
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
		`ouroboros_info{version="v8.1.0"`,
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
	for _, want := range []string{`"v8.1.0"`, `"redis_decoy"`, `"pg_decoy"`} {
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
	if typeLines != 78 {
		t.Fatalf("OpenMetrics family count=%d, want 78", typeLines)
	}
	for _, want := range []string{
		"ouroboros_dns_probes_total 2\n",
		`ouroboros_info{version="v8.1.0"`,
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
	for _, want := range []string{`"v8.1.0"`, `"dns_decoy"`, `"labyrinth_git"`, `"labyrinth_s3_list"`} {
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

	// 4. Verify Console /control/metrics exposes 78 families and ouroboros_smtp_probes_total == 1.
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
	if typeLines != 78 {
		t.Fatalf("OpenMetrics family count=%d, want 78", typeLines)
	}
	for _, want := range []string{
		"ouroboros_smtp_probes_total 1\n",
		`ouroboros_info{version="v8.1.0"`,
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 5. Graceful shutdown drains HTTP + Console + SMTP cleanly and flushes OCSF v8.1.0 log.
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
	for _, want := range []string{`"v8.1.0"`, `"smtp_decoy"`, `"/smtp/data"`, `"SMTP"`} {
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

	// 1. All 8 core formats to stdout (-out -) and atomic file -> exit code 0.
	formatCases := []struct {
		format  string
		mustSee []string
	}{
		{"markdown", []string{"# Ouroboros 离线战役取证与 ADCR 复盘报告", "aabbccddeeff", "T1552.001"}},
		{"json", []string{`"schema_version": "ouroboros-forensics-v1"`, `"aabbccddeeff"`, `"campaigns_total": 1`}},
		{"sigma", []string{"title:", "detection:", "198.51.100.10"}},
		{"iocs-csv", []string{"type,value,campaign_id", "198.51.100.10", "203.0.113.20"}},
		{"timeline", []string{"# Ouroboros 攻击杀伤链与 HoneyToken 血缘时间线报告", "ouroboros-timeline-v1", "aabbccddeeff", "ht-aabbccdd-0001"}},
		{"timeline-json", []string{`"schema_version": "ouroboros-timeline-v1"`, `"aabbccddeeff"`, `"lineages"`, `"phase_summary"`, `"ht-aabbccdd-0001"`}},
		{"sarif", []string{`"version": "2.1.0"`, `"ouroboros-sarif-v1"`, `"OURO-001"`, `"aabbccddeeff"`, `"v8.1.0"`}},
		{"attack-navigator", []string{`"domain": "enterprise-attack"`, `"ouroboros-attack-navigator-v1"`, `"forensics_offline"`, `"T1552.001"`, `"v8.1.0"`}},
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
		if tc.format == "sarif" {
			if verr := forensics.ValidateSARIF(out.Bytes()); verr != nil {
				t.Fatalf("forensics format=sarif stdout failed ValidateSARIF: %v\n%s", verr, out.String())
			}
		}
		if tc.format == "attack-navigator" {
			if verr := forensics.ValidateAttackNavigator(out.Bytes()); verr != nil {
				t.Fatalf("forensics format=attack-navigator stdout failed ValidateAttackNavigator: %v\n%s", verr, out.String())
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
		if tc.format == "sarif" {
			if verr := forensics.ValidateSARIF(fileData); verr != nil {
				t.Fatalf("forensics format=sarif file failed ValidateSARIF: %v", verr)
			}
		}
		if tc.format == "attack-navigator" {
			if verr := forensics.ValidateAttackNavigator(fileData); verr != nil {
				t.Fatalf("forensics format=attack-navigator file failed ValidateAttackNavigator: %v", verr)
			}
		}
	}

	// 2. Stdin input (-in -) -> exit code 0 (json + timeline-json + sarif + attack-navigator with -campaign).
	var stdinOut bytes.Buffer
	err := runWithInput(context.Background(), []string{"forensics", "-in", "-", "-format", "json"}, strings.NewReader(sampleLog), &stdinOut)
	if code := exitCodeOf(err); code != 0 || !strings.Contains(stdinOut.String(), `"ouroboros-forensics-v1"`) {
		t.Fatalf("forensics stdin failed: code=%d err=%v out=%s", code, err, stdinOut.String())
	}
	stdinOut.Reset()
	err = runWithInput(context.Background(), []string{"forensics", "-in", "-", "-format", "timeline-json"}, strings.NewReader(sampleLog), &stdinOut)
	if code := exitCodeOf(err); code != 0 || !strings.Contains(stdinOut.String(), `"ouroboros-timeline-v1"`) {
		t.Fatalf("forensics stdin timeline-json failed: code=%d err=%v out=%s", code, err, stdinOut.String())
	}
	stdinOut.Reset()
	err = runWithInput(context.Background(), []string{"forensics", "-in", "-", "-format", "sarif", "-campaign", "aabbccddeeff"}, strings.NewReader(sampleLog), &stdinOut)
	if code := exitCodeOf(err); code != 0 {
		t.Fatalf("forensics stdin sarif failed: code=%d err=%v out=%s", code, err, stdinOut.String())
	}
	if verr := forensics.ValidateSARIF(stdinOut.Bytes()); verr != nil {
		t.Fatalf("forensics stdin sarif failed ValidateSARIF: %v\n%s", verr, stdinOut.String())
	}
	if !strings.Contains(stdinOut.String(), `"campaignFilter": "aabbccddeeff"`) {
		t.Fatalf("forensics stdin sarif missing campaignFilter:\n%s", stdinOut.String())
	}
	stdinOut.Reset()
	err = runWithInput(context.Background(), []string{"forensics", "-in", "-", "-format", "attack-navigator", "-campaign", "aabbccddeeff"}, strings.NewReader(sampleLog), &stdinOut)
	if code := exitCodeOf(err); code != 0 {
		t.Fatalf("forensics stdin attack-navigator failed: code=%d err=%v out=%s", code, err, stdinOut.String())
	}
	if verr := forensics.ValidateAttackNavigator(stdinOut.Bytes()); verr != nil {
		t.Fatalf("forensics stdin attack-navigator failed ValidateAttackNavigator: %v\n%s", verr, stdinOut.String())
	}
	if !strings.Contains(stdinOut.String(), `"Ouroboros Active-Defense ATT&CK Coverage (aabbccddeeff)"`) {
		t.Fatalf("forensics stdin attack-navigator missing campaign name suffix:\n%s", stdinOut.String())
	}

	// 3. Usage/format errors -> exit code 2.
	for _, badArgs := range [][]string{
		{"forensics"},
		{"forensics", "-in", logPath, "-format", "xml"},
		{"forensics", "-in", logPath, "-format", "sarif", "-siem-index", "secops"},
		{"forensics", "-in", logPath, "-format", "attack-navigator", "-siem-index", "secops"},
		{"forensics", "-in", logPath, "-format", "attack-navigator", "-evidence-key-file", "unused.key"},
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

func writeTestPEMPair(t *testing.T, dir string, keyMode os.FileMode) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{Organization: []string{"Test Ops"}, CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, keyMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, keyMode); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestServeTLSJA4WebSocketAndLogRotationEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "v42-e2e.ocsf.jsonl")

	// 1. Verify PEM key with loose 0644 permissions is rejected when loading -tls-cert/-tls-key.
	if runtime.GOOS != "windows" {
		badCert, badKey := writeTestPEMPair(t, filepath.Join(t.TempDir()), 0644)
		ctxBad, cancelBad := context.WithCancel(context.Background())
		cancelBad()
		if err := run(ctxBad, []string{"serve", "-listen", "127.0.0.1:0", "-tls-listen", "127.0.0.1:0", "-tls-cert", badCert, "-tls-key", badKey, "-console", "off"}, &bytes.Buffer{}); err == nil {
			t.Fatal("expected serve to reject 0644 -tls-key")
		}
	}

	// 2. Verify valid 0600 PEM cert/key loads cleanly.
	pemDir := t.TempDir()
	okCert, okKey := writeTestPEMPair(t, pemDir, 0600)
	{
		var pemOut bytes.Buffer
		ctxPEM, cancelPEM := context.WithCancel(context.Background())
		cancelPEM()
		if err := run(ctxPEM, []string{"serve", "-listen", "127.0.0.1:0", "-tls-listen", "127.0.0.1:0", "-tls-cert", okCert, "-tls-key", okKey, "-console", "off"}, &pemOut); err != nil {
			t.Fatalf("serve with 0600 PEM cert/key failed: %v", err)
		}
		if !strings.Contains(pemOut.String(), "TLS Decoy: https://") || !strings.Contains(pemOut.String(), "PEM cert") {
			t.Fatalf("expected TLS Decoy PEM cert line in output:\n%s", pemOut.String())
		}
	}

	// 3. Full live E2E: ephemeral TLS/JA4 + HTTP RFC 6455 WebSocket + bounded OCSF log rotation.
	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-tls-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-log", logFile,
			"-log-format", "ocsf",
			"-log-max-bytes", "3072",
			"-log-max-backups", "16",
		}, &out)
	}()

	var targetURL, tlsURL, observerBase, observerKey string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "TLS Decoy: "):
					rest := strings.TrimSpace(strings.TrimPrefix(line, "TLS Decoy: "))
					tlsURL, _, _ = strings.Cut(rest, " ")
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					obs := strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): "))
					observerBase, observerKey, _ = strings.Cut(obs, "#key=")
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || tlsURL == "" || observerBase == "" || observerKey == "" {
		cancel()
		t.Fatalf("failed to parse startup addresses:\n%s", out.String())
	}

	// 3a. Real tls.Dial + HTTPS request against TLS Decoy -> captures valid 36B JA4.
	tlsAddr := strings.TrimSuffix(strings.TrimPrefix(tlsURL, "https://"), "/")
	rawTLSConn, err := tls.Dial("tcp", tlsAddr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "helios-ops.internal",
		NextProtos:         []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls.Dial %s: %v", tlsAddr, err)
	}
	_ = rawTLSConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(rawTLSConn, "GET /.env HTTP/1.1\r\nHost: helios-ops.internal\r\nUser-Agent: cli-tls-e2e/1.0\r\nConnection: close\r\n\r\n"); err != nil {
		_ = rawTLSConn.Close()
		t.Fatalf("write HTTPS request: %v", err)
	}
	tlsResp, err := http.ReadResponse(bufio.NewReader(rawTLSConn), nil)
	if err != nil {
		_ = rawTLSConn.Close()
		t.Fatalf("read HTTPS response: %v", err)
	}
	_, _ = io.Copy(io.Discard, tlsResp.Body)
	_ = tlsResp.Body.Close()
	_ = rawTLSConn.Close()
	if tlsResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS GET /.env status=%d, want 200", tlsResp.StatusCode)
	}

	// Send additional HTTPS requests to exceed -log-max-bytes=3072 and trigger real .1 log rotation.
	httpsClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "helios-ops.internal"},
		},
	}
	defer httpsClient.CloseIdleConnections()
	for i := 0; i < 4; i++ {
		r, err := httpsClient.Get(strings.TrimRight(tlsURL, "/") + "/robots.txt")
		if err != nil {
			t.Fatalf("HTTPS GET /robots.txt #%d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
	}

	// 3b. Real TCP RFC 6455 WebSocket upgrade -> ChannelWebSocket=23 session_token -> redeem on HTTP /api/v1/services.
	httpAddr := strings.TrimSuffix(strings.TrimPrefix(targetURL, "http://"), "/")
	wsConn, err := net.DialTimeout("tcp", httpAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial WS target %s: %v", httpAddr, err)
	}
	_ = wsConn.SetDeadline(time.Now().Add(5 * time.Second))
	const wsKey = "dGhlIHNhbXBsZSBub25jZQ=="
	wsReq := "GET /api/v1/ws HTTP/1.1\r\nHost: " + httpAddr + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + wsKey + "\r\nUser-Agent: cli-ws-e2e/1.0\r\n\r\n"
	if _, err := io.WriteString(wsConn, wsReq); err != nil {
		_ = wsConn.Close()
		t.Fatalf("write WS handshake: %v", err)
	}
	wsBr := bufio.NewReader(wsConn)
	wsResp, err := http.ReadResponse(wsBr, nil)
	if err != nil || wsResp.StatusCode != http.StatusSwitchingProtocols {
		_ = wsConn.Close()
		t.Fatalf("WS 101 handshake failed: err=%v resp=%+v", err, wsResp)
	}
	// Read initial unmasked session_ready Text frame using site.ParseWSFrame.
	var frameBuf bytes.Buffer
	tmp := make([]byte, 4096)
	var readyFrame site.WSFrame
	for {
		n, rerr := wsBr.Read(tmp)
		if n > 0 {
			frameBuf.Write(tmp[:n])
		}
		fr, _, perr := site.ParseWSFrame(frameBuf.Bytes())
		if perr == nil {
			readyFrame = fr
			break
		}
		if rerr != nil {
			_ = wsConn.Close()
			t.Fatalf("read WS session_ready frame: rerr=%v perr=%v", rerr, perr)
		}
	}
	_ = wsConn.Close()

	var readyDoc struct {
		Type         string `json:"type"`
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(readyFrame.Payload, &readyDoc); err != nil || readyDoc.Type != "session_ready" || readyDoc.SessionToken == "" {
		t.Fatalf("invalid WS session_ready payload: err=%v body=%s", err, string(readyFrame.Payload))
	}

	httpClient := &http.Client{Timeout: 5 * time.Second}
	obsBase := strings.TrimRight(observerBase, "/")

	// Verify WS token via /control/verify-token has ChannelWebSocket (23, "websocket").
	vtReq, _ := http.NewRequest(http.MethodPost, obsBase+"/control/verify-token", strings.NewReader(`{"token":"`+readyDoc.SessionToken+`"}`))
	vtReq.Header.Set("Authorization", "Bearer "+observerKey)
	vtReq.Header.Set("Content-Type", "application/json")
	vtResp, err := httpClient.Do(vtReq)
	if err != nil {
		t.Fatalf("POST /control/verify-token: %v", err)
	}
	vtBody, _ := io.ReadAll(vtResp.Body)
	_ = vtResp.Body.Close()
	var tv struct {
		Valid     bool   `json:"valid"`
		ChannelID uint8  `json:"channel_id"`
		Channel   string `json:"channel"`
	}
	if err := json.Unmarshal(vtBody, &tv); err != nil || !tv.Valid || tv.ChannelID != scene.ChannelWebSocket || tv.Channel != "websocket" {
		t.Fatalf("verify-token WS token mismatch: err=%v body=%s", err, string(vtBody))
	}

	// Redeem ChannelWebSocket token on HTTP /api/v1/services -> 200 OK.
	redReq, _ := http.NewRequest(http.MethodGet, strings.TrimRight(targetURL, "/")+"/api/v1/services", nil)
	redReq.Header.Set("Authorization", "Bearer "+readyDoc.SessionToken)
	redReq.Header.Set("User-Agent", "cli-ws-redeemer/1.0")
	redResp, err := httpClient.Do(redReq)
	if err != nil {
		t.Fatalf("redeem WS token: %v", err)
	}
	_, _ = io.Copy(io.Discard, redResp.Body)
	_ = redResp.Body.Close()
	if redResp.StatusCode != http.StatusOK {
		t.Fatalf("redeem WS token status=%d, want 200", redResp.StatusCode)
	}

	// 3c. Verify /control/snapshot carries valid 36B Event.JA4.
	snapReq, _ := http.NewRequest(http.MethodGet, obsBase+"/control/snapshot", nil)
	snapReq.Header.Set("Authorization", "Bearer "+observerKey)
	snapResp, err := httpClient.Do(snapReq)
	if err != nil {
		t.Fatalf("GET /control/snapshot: %v", err)
	}
	snapBody, _ := io.ReadAll(snapResp.Body)
	_ = snapResp.Body.Close()
	var snapDoc struct {
		Events []struct {
			JA4 string `json:"ja4"`
		} `json:"events"`
	}
	if err := json.Unmarshal(snapBody, &snapDoc); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	var gotJA4 string
	for _, ev := range snapDoc.Events {
		if ev.JA4 != "" {
			gotJA4 = ev.JA4
			break
		}
	}
	if !tlsfp.ValidJA4(gotJA4) {
		t.Fatalf("expected valid 36B Event.JA4 in snapshot, got %q", gotJA4)
	}

	// 3d. Poll /control/metrics until async log sink completes rotation (>= 1) and verify all 3 v4.2 metrics.
	var tlsCnt, wsCnt, rotCnt uint64
	mDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(mDeadline) {
		mReq, _ := http.NewRequest(http.MethodGet, obsBase+"/control/metrics", nil)
		mReq.Header.Set("Authorization", "Bearer "+observerKey)
		mResp, err := httpClient.Do(mReq)
		if err == nil {
			mBody, _ := io.ReadAll(mResp.Body)
			_ = mResp.Body.Close()
			for _, line := range strings.Split(string(mBody), "\n") {
				switch {
				case strings.HasPrefix(line, "ouroboros_tls_fingerprints_total "):
					tlsCnt, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "ouroboros_tls_fingerprints_total ")), 10, 64)
				case strings.HasPrefix(line, "ouroboros_websocket_sessions_total "):
					wsCnt, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "ouroboros_websocket_sessions_total ")), 10, 64)
				case strings.HasPrefix(line, "ouroboros_sink_log_rotations_total "):
					rotCnt, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "ouroboros_sink_log_rotations_total ")), 10, 64)
				}
			}
			if tlsCnt >= 1 && wsCnt >= 1 && rotCnt >= 1 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if tlsCnt < 1 || wsCnt < 1 || rotCnt < 1 {
		t.Fatalf("expected tls>=1 ws>=1 rot>=1 in /control/metrics, got tls=%d ws=%d rot=%d", tlsCnt, wsCnt, rotCnt)
	}

	// 3e. Graceful shutdown -> verify .1 rotated backup exists with strict 0600 mode and OCSF ja4 field.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned error on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for serve shutdown")
	}

	rot1 := logFile + ".1"
	fi, err := os.Lstat(rot1)
	if err != nil {
		t.Fatalf("expected rotated log backup %s: %v", rot1, err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0600 {
		t.Fatalf("rotated log %s mode=%o, want 0600", rot1, fi.Mode().Perm())
	}
	var combinedBuf strings.Builder
	for i := 0; i <= 16; i++ {
		p := logFile
		if i > 0 {
			p = fmt.Sprintf("%s.%d", logFile, i)
		}
		if b, err := os.ReadFile(p); err == nil {
			combinedBuf.Write(b)
			combinedBuf.WriteByte('\n')
		}
	}
	combined := combinedBuf.String()
	for _, want := range []string{`"v8.1.0"`, `"ja4":"` + gotJA4 + `"`, `"ws_decoy"`} {
		if !strings.Contains(combined, want) {
			t.Errorf("combined rotated OCSF logs missing %s", want)
		}
	}
}

func appendTestMySQLLenEncInt(dst []byte, v uint64) []byte {
	switch {
	case v < 251:
		return append(dst, byte(v))
	case v < 1<<16:
		return append(dst, 0xfc, byte(v), byte(v>>8))
	case v < 1<<24:
		return append(dst, 0xfd, byte(v), byte(v>>8), byte(v>>16))
	default:
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		return append(append(dst, 0xfe), b[:]...)
	}
}

func readTestMySQLLenEncInt(b []byte) (val uint64, consumed int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch b[0] {
	case 0xfc:
		if len(b) < 3 {
			return 0, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3, true
	case 0xfd:
		if len(b) < 4 {
			return 0, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, true
	case 0xfe:
		if len(b) < 9 {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9, true
	default:
		return uint64(b[0]), 1, true
	}
}

func buildTestMySQLHandshakeResp41(user, pass, db, programName string) []byte {
	flags := mysqldecoy.CapLongPassword |
		mysqldecoy.CapFoundRows |
		mysqldecoy.CapLongFlag |
		mysqldecoy.CapConnectWithDB |
		mysqldecoy.CapProtocol41 |
		mysqldecoy.CapTransactions |
		mysqldecoy.CapSecureConnection |
		mysqldecoy.CapPluginAuth |
		mysqldecoy.CapConnectAttrs |
		mysqldecoy.CapPluginAuthLenencClientData

	var body bytes.Buffer
	var hdr [32]byte
	binary.LittleEndian.PutUint32(hdr[0:4], flags)
	binary.LittleEndian.PutUint32(hdr[4:8], 16<<20)
	hdr[8] = mysqldecoy.CharsetUTF8MB4
	body.Write(hdr[:])

	body.WriteString(user)
	body.WriteByte(0)

	authResp := append([]byte(pass), 0)
	body.Write(appendTestMySQLLenEncInt(nil, uint64(len(authResp))))
	body.Write(authResp)

	body.WriteString(db)
	body.WriteByte(0)

	body.WriteString(mysqldecoy.DefaultAuthPlugin)
	body.WriteByte(0)

	var kv bytes.Buffer
	attrs := [][2]string{
		{"_client_name", "ouroboros-cli-test"},
		{"_program_name", programName},
		{"_os", "Linux"},
	}
	for _, a := range attrs {
		kv.Write(appendTestMySQLLenEncInt(nil, uint64(len(a[0]))))
		kv.WriteString(a[0])
		kv.Write(appendTestMySQLLenEncInt(nil, uint64(len(a[1]))))
		kv.WriteString(a[1])
	}
	body.Write(appendTestMySQLLenEncInt(nil, uint64(kv.Len())))
	body.Write(kv.Bytes())

	return mysqldecoy.EncodePacket(1, body.Bytes())
}

func TestServeMySQLContainerAPIAndDoctorEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "v50-e2e.ocsf.jsonl")

	// Write a 0600 console key file so ouroboros doctor can audit both key permissions and -live-console.
	keyFile := filepath.Join(dir, "console.key")
	const testKey = "v50_doctor_live_console_key_0123456789abcdef"
	if err := os.WriteFile(keyFile, []byte(testKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	scenarioFile := filepath.Join(dir, "scenario.json")
	if err := os.WriteFile(scenarioFile, config.Default, 0600); err != nil {
		t.Fatal(err)
	}

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", keyFile,
			"-mysql-listen", "127.0.0.1:0",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, mysqlAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase = strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): "))
				case strings.HasPrefix(line, "MySQL Decoy: "):
					mysqlAddr = strings.TrimSpace(strings.TrimPrefix(line, "MySQL Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || mysqlAddr == "" {
		cancel()
		t.Fatalf("failed to parse startup addresses:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	// 1. Fetch /.env and extract MYSQL_URL HoneyToken credentials.
	envResp, err := client.Get(base + "/.env")
	if err != nil {
		t.Fatalf("GET /.env: %v", err)
	}
	envBody, _ := io.ReadAll(envResp.Body)
	_ = envResp.Body.Close()
	if envResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.env status=%d", envResp.StatusCode)
	}
	var mysqlUser, mysqlPass, mysqlDB string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "MYSQL_URL=") {
			u, perr := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "MYSQL_URL=")))
			if perr != nil || u.User == nil {
				t.Fatalf("invalid MYSQL_URL line %q: %v", line, perr)
			}
			mysqlUser = u.User.Username()
			mysqlPass, _ = u.User.Password()
			mysqlDB = strings.TrimPrefix(u.Path, "/")
		}
	}
	if mysqlUser == "" || !strings.HasPrefix(mysqlPass, "hlk_") || mysqlDB == "" {
		t.Fatalf("missing MYSQL_URL token in /.env:\n%s", string(envBody))
	}

	// 2. Dial live MySQL Protocol v10 decoy, authenticate with MYSQL_URL token, query api_keys for ChannelMySQL=24 token.
	mConn, err := net.DialTimeout("tcp", mysqlAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial MySQL decoy %s: %v", mysqlAddr, err)
	}
	_ = mConn.SetDeadline(time.Now().Add(5 * time.Second))
	mbr := bufio.NewReader(mConn)

	// 2a. Initial Handshake v10 (seq=0, proto=0x0a)
	seq, hsPayload, _, err := mysqldecoy.ReadPacket(mbr, mysqldecoy.MaxPacketBytes)
	if err != nil || seq != 0 || len(hsPayload) < 10 || hsPayload[0] != mysqldecoy.ProtocolVersion10 {
		_ = mConn.Close()
		t.Fatalf("initial MySQL handshake failed: seq=%d len=%d err=%v", seq, len(hsPayload), err)
	}

	// 2b. HandshakeResponse41 -> expect OK (0x00)
	if _, err := mConn.Write(buildTestMySQLHandshakeResp41(mysqlUser, mysqlPass, mysqlDB, "cli-mysql-e2e")); err != nil {
		_ = mConn.Close()
		t.Fatalf("write HandshakeResponse41: %v", err)
	}
	_, okPay, _, err := mysqldecoy.ReadPacket(mbr, mysqldecoy.MaxPacketBytes)
	if err != nil || len(okPay) == 0 || okPay[0] != 0x00 {
		_ = mConn.Close()
		t.Fatalf("expected MySQL OK after auth, got err=%v payload=%x", err, okPay)
	}

	// 2c. COM_QUERY "SELECT * FROM api_keys" -> decode Text ResultSet rows for ChannelMySQL=24 token
	qPay := append([]byte{mysqldecoy.ComQuery}, []byte("SELECT * FROM api_keys")...)
	if _, err := mConn.Write(mysqldecoy.EncodePacket(0, qPay)); err != nil {
		_ = mConn.Close()
		t.Fatalf("write COM_QUERY: %v", err)
	}
	_, colCountPay, _, err := mysqldecoy.ReadPacket(mbr, mysqldecoy.MaxPacketBytes)
	if err != nil || len(colCountPay) == 0 || colCountPay[0] == 0xff {
		_ = mConn.Close()
		t.Fatalf("expected column count packet, got err=%v pay=%x", err, colCountPay)
	}
	colCount, _, ok := readTestMySQLLenEncInt(colCountPay)
	if !ok || colCount == 0 {
		_ = mConn.Close()
		t.Fatalf("invalid column count %d", colCount)
	}
	for i := uint64(0); i < colCount; i++ {
		if _, _, _, err := mysqldecoy.ReadPacket(mbr, mysqldecoy.MaxPacketBytes); err != nil {
			_ = mConn.Close()
			t.Fatalf("read col def %d: %v", i, err)
		}
	}
	// EOF after column definitions
	_, eofCols, _, err := mysqldecoy.ReadPacket(mbr, mysqldecoy.MaxPacketBytes)
	if err != nil || len(eofCols) == 0 || eofCols[0] != 0xfe {
		_ = mConn.Close()
		t.Fatalf("expected EOF after col defs, got err=%v pay=%x", err, eofCols)
	}
	var mysqlMintedTok string
	for {
		_, rowPay, _, err := mysqldecoy.ReadPacket(mbr, mysqldecoy.MaxPacketBytes)
		if err != nil {
			_ = mConn.Close()
			t.Fatalf("read resultset row: %v", err)
		}
		if len(rowPay) > 0 && len(rowPay) < 9 && rowPay[0] == 0xfe {
			break
		}
		pos := 0
		for pos < len(rowPay) {
			if rowPay[pos] == 0xfb {
				pos++
				continue
			}
			slen, c, ok := readTestMySQLLenEncInt(rowPay[pos:])
			if !ok || pos+c+int(slen) > len(rowPay) {
				break
			}
			pos += c
			cell := string(rowPay[pos : pos+int(slen)])
			pos += int(slen)
			if strings.HasPrefix(cell, "hlk_") && mysqlMintedTok == "" {
				mysqlMintedTok = cell
			}
		}
	}
	if !strings.HasPrefix(mysqlMintedTok, "hlk_") {
		_ = mConn.Close()
		t.Fatalf("MySQL SELECT * FROM api_keys did not return hlk_ HoneyToken")
	}

	// 2d. COM_QUIT and wait for server EOF so OnProbe (RecordMySQLProbe) finishes before verification.
	_, _ = mConn.Write(mysqldecoy.EncodePacket(0, []byte{mysqldecoy.ComQuit}))
	var eofBuf [1]byte
	_, _ = mConn.Read(eofBuf[:])
	_ = mConn.Close()

	// 3. Redeem ChannelMySQL=24 token back on HTTP /api/v1/services -> 200 OK.
	redeemReq, _ := http.NewRequest(http.MethodGet, base+"/api/v1/services", nil)
	redeemReq.Header.Set("Authorization", "Bearer "+mysqlMintedTok)
	redeemReq.Header.Set("User-Agent", "cli-mysql-redeemer/1.0")
	redeemResp, err := client.Do(redeemReq)
	if err != nil {
		t.Fatalf("HTTP redeem ChannelMySQL token: %v", err)
	}
	_, _ = io.ReadAll(redeemResp.Body)
	_ = redeemResp.Body.Close()
	if redeemResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP redeem ChannelMySQL status=%d, want 200", redeemResp.StatusCode)
	}

	// Verify ChannelMySQL=24 via Console /control/verify-token.
	vtReq, _ := http.NewRequest(http.MethodPost, obsBase+"/control/verify-token", strings.NewReader(`{"token":"`+mysqlMintedTok+`"}`))
	vtReq.Header.Set("Authorization", "Bearer "+testKey)
	vtReq.Header.Set("Content-Type", "application/json")
	vtResp, err := client.Do(vtReq)
	if err != nil {
		t.Fatalf("verify-token ChannelMySQL: %v", err)
	}
	vtBody, _ := io.ReadAll(vtResp.Body)
	_ = vtResp.Body.Close()
	var tv struct {
		Valid     bool   `json:"valid"`
		ChannelID uint8  `json:"channel_id"`
		Channel   string `json:"channel"`
	}
	if err := json.Unmarshal(vtBody, &tv); err != nil || !tv.Valid || tv.ChannelID != scene.ChannelMySQL || tv.Channel != "mysql" {
		t.Fatalf("unexpected verify-token for ChannelMySQL: status=%d err=%v body=%s", vtResp.StatusCode, err, string(vtBody))
	}

	// 4. Exercise Container API routes: GET /containers/json + POST /containers/create -> redeem ChannelContainerAPI=25.
	ctListResp, err := client.Get(base + "/containers/json")
	if err != nil {
		t.Fatalf("GET /containers/json: %v", err)
	}
	_, _ = io.ReadAll(ctListResp.Body)
	_ = ctListResp.Body.Close()
	if ctListResp.StatusCode != http.StatusOK || ctListResp.Header.Get("Api-Version") != "1.45" {
		t.Fatalf("GET /containers/json: status=%d api=%q", ctListResp.StatusCode, ctListResp.Header.Get("Api-Version"))
	}

	ctCreateResp, err := client.Post(base+"/containers/create", "application/json", strings.NewReader(`{"Image":"alpine:3.20","HostConfig":{"Privileged":true}}`))
	if err != nil {
		t.Fatalf("POST /containers/create: %v", err)
	}
	ctCreateBody, _ := io.ReadAll(ctCreateResp.Body)
	_ = ctCreateResp.Body.Close()
	if ctCreateResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /containers/create status=%d body=%s", ctCreateResp.StatusCode, string(ctCreateBody))
	}
	var createDoc struct {
		ID             string `json:"Id"`
		BootstrapToken string `json:"bootstrap_token"`
	}
	if err := json.Unmarshal(ctCreateBody, &createDoc); err != nil || len(createDoc.ID) != 64 || !strings.HasPrefix(createDoc.BootstrapToken, "hlk_") {
		t.Fatalf("unexpected POST /containers/create body: %s", string(ctCreateBody))
	}
	ctRedeemReq, _ := http.NewRequest(http.MethodGet, base+"/api/v1/services", nil)
	ctRedeemReq.Header.Set("Authorization", "Bearer "+createDoc.BootstrapToken)
	ctRedeemReq.Header.Set("User-Agent", "cli-container-redeemer/1.0")
	ctRedeemResp, err := client.Do(ctRedeemReq)
	if err != nil || ctRedeemResp.StatusCode != http.StatusOK {
		t.Fatalf("redeem ChannelContainerAPI token failed: err=%v resp=%+v", err, ctRedeemResp)
	}
	_, _ = io.ReadAll(ctRedeemResp.Body)
	_ = ctRedeemResp.Body.Close()

	// 5. Run `ouroboros doctor` against the LIVE console (tests 78 OpenMetrics families + 421 StrictAuthority + scenario + 0600 key)!
	var docOut bytes.Buffer
	docErr := run(ctx, []string{
		"doctor",
		"-scenario", scenarioFile,
		"-key-file", keyFile,
		"-live-console", obsBase,
		"-json",
	}, &docOut)
	if docErr != nil {
		t.Fatalf("ouroboros doctor live pass failed: err=%v out=%s", docErr, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.SchemaVersion != doctor.SchemaVersion || docRep.Version != "v8.1.0" || docRep.FailCount != 0 {
		t.Fatalf("unexpected doctor report: %+v", docRep)
	}
	var sawLivePass bool
	for _, chk := range docRep.Checks {
		if chk.Name == "live_console_probe" && chk.Passed && !chk.Skipped {
			sawLivePass = true
		}
	}
	if !sawLivePass {
		t.Fatalf("doctor report missing passed live_console_probe: %+v", docRep.Checks)
	}

	// 5b. Verify `ouroboros doctor` text mode exit 0, no-flags exit 2, and fail exit 1 (0644 key file).
	var docTextOut bytes.Buffer
	if err := run(ctx, []string{"doctor", "-key-file", keyFile}, &docTextOut); err != nil || !strings.Contains(docTextOut.String(), "console_key_perms") {
		t.Fatalf("doctor text mode failed: err=%v out=%s", err, docTextOut.String())
	}
	var docUsageOut bytes.Buffer
	if err := run(ctx, []string{"doctor"}, &docUsageOut); exitCodeOf(err) != 2 {
		t.Fatalf("doctor without targets exit=%d (err=%v), want 2", exitCodeOf(err), err)
	}
	if runtime.GOOS != "windows" {
		badKeyFile := filepath.Join(dir, "world-readable.key")
		if err := os.WriteFile(badKeyFile, []byte(testKey+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		var docFailOut bytes.Buffer
		failErr := run(ctx, []string{"doctor", "-key-file", badKeyFile, "-json"}, &docFailOut)
		if exitCodeOf(failErr) != 1 {
			t.Fatalf("doctor on 0644 key file exit=%d (err=%v), want 1", exitCodeOf(failErr), failErr)
		}
		if strings.Contains(docFailOut.String(), testKey) {
			t.Fatalf("doctor output leaked console key!")
		}
	}

	// 6. Verify /control/metrics exposes 78 families with mysql=1 and container_api=2.
	mReq, _ := http.NewRequest(http.MethodGet, obsBase+"/control/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer "+testKey)
	mResp, err := client.Do(mReq)
	if err != nil {
		t.Fatalf("GET /control/metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mText := string(mBody)
	for _, want := range []string{
		"ouroboros_mysql_probes_total 1\n",
		"ouroboros_container_api_probes_total 2\n",
		`ouroboros_info{version="v8.1.0"`,
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 7. Graceful shutdown drains HTTP + Console + MySQL cleanly and flushes OCSF v8.1.0 log.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with MySQL decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{`"v8.1.0"`, `"mysql_decoy"`, `"/mysql/query"`, `"MYSQL"`, `"container_api_containers"`, `"container_api_create"`} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
}

func TestServeLDAPMemcachedAndDoctorV510EndToEnd(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "v51-e2e.ocsf.jsonl")

	keyFile := filepath.Join(dir, "console.key")
	const testKey = "v51_ldap_memcached_console_key_0123456789abc"
	if err := os.WriteFile(keyFile, []byte(testKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	scenarioFile := filepath.Join(dir, "scenario.json")
	if err := os.WriteFile(scenarioFile, config.Default, 0600); err != nil {
		t.Fatal(err)
	}

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", keyFile,
			"-ldap-listen", "127.0.0.1:0",
			"-memcached-listen", "127.0.0.1:0",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, ldapAddr, memcachedAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase = strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): "))
				case strings.HasPrefix(line, "LDAP Decoy: "):
					ldapAddr = strings.TrimSpace(strings.TrimPrefix(line, "LDAP Decoy: "))
				case strings.HasPrefix(line, "Memcached Decoy: "):
					memcachedAddr = strings.TrimSpace(strings.TrimPrefix(line, "Memcached Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || ldapAddr == "" || memcachedAddr == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	// 1. Fetch /.env and extract LDAP_URL credentials & MEMCACHED_ADDR.
	envResp, err := client.Get(base + "/.env")
	if err != nil {
		t.Fatalf("GET /.env: %v", err)
	}
	envBody, _ := io.ReadAll(envResp.Body)
	_ = envResp.Body.Close()
	if envResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.env status=%d", envResp.StatusCode)
	}
	var ldapBindDN, ldapPass, mcEnvAddr string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "LDAP_URL=") {
			u, perr := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "LDAP_URL=")))
			if perr != nil || u.User == nil {
				t.Fatalf("invalid LDAP_URL line %q: %v", line, perr)
			}
			ldapBindDN = u.User.Username()
			ldapPass, _ = u.User.Password()
		}
		if strings.HasPrefix(line, "MEMCACHED_ADDR=") {
			mcEnvAddr = strings.TrimSpace(strings.TrimPrefix(line, "MEMCACHED_ADDR="))
		}
	}
	if ldapBindDN == "" || !strings.HasPrefix(ldapPass, "hlk_") || mcEnvAddr == "" {
		t.Fatalf("missing LDAP_URL or MEMCACHED_ADDR in /.env:\n%s", string(envBody))
	}

	// 2. Dial live RFC 4511 LDAPv3 decoy: Simple Bind with LDAP_URL token -> RootDSE -> Directory Search -> ChannelLDAP=26 token.
	lConn, err := net.DialTimeout("tcp", ldapAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial LDAP decoy %s: %v", ldapAddr, err)
	}
	_ = lConn.SetDeadline(time.Now().Add(5 * time.Second))
	lbr := bufio.NewReader(lConn)

	if _, err := lConn.Write(ldapdecoy.EncodeSimpleBindRequest(1, ldapBindDN, ldapPass)); err != nil {
		_ = lConn.Close()
		t.Fatalf("write LDAP BindRequest: %v", err)
	}
	bindResp, _, err := ldapdecoy.ReadMessage(lbr, ldapdecoy.MaxPacketBytes)
	if err != nil || bindResp.OpTag != ldapdecoy.AppBindResponse || bindResp.Result == nil || bindResp.Result.ResultCode != ldapdecoy.ResultSuccess {
		_ = lConn.Close()
		t.Fatalf("unexpected LDAP BindResponse: msg=%+v err=%v", bindResp, err)
	}

	// RootDSE search
	if _, err := lConn.Write(ldapdecoy.EncodeSearchRequest(2, "", ldapdecoy.ScopeBaseObject, ldapdecoy.EncodeFilterPresent("objectClass"), nil)); err != nil {
		_ = lConn.Close()
		t.Fatalf("write LDAP RootDSE SearchRequest: %v", err)
	}
	var rootNamingCtx string
	for {
		msg, _, rerr := ldapdecoy.ReadMessage(lbr, ldapdecoy.MaxPacketBytes)
		if rerr != nil {
			_ = lConn.Close()
			t.Fatalf("read RootDSE response: %v", rerr)
		}
		if msg.OpTag == ldapdecoy.AppSearchResultEntry && msg.Entry != nil {
			for _, attr := range msg.Entry.Attributes {
				if strings.EqualFold(attr.Type, "namingContexts") && len(attr.Values) > 0 {
					rootNamingCtx = attr.Values[0]
				}
			}
		} else if msg.OpTag == ldapdecoy.AppSearchResultDone {
			if msg.Result == nil || msg.Result.ResultCode != ldapdecoy.ResultSuccess {
				_ = lConn.Close()
				t.Fatalf("RootDSE SearchResultDone error: %+v", msg.Result)
			}
			break
		}
	}
	if rootNamingCtx == "" {
		_ = lConn.Close()
		t.Fatal("RootDSE response missing namingContexts")
	}

	// Directory subtree search -> extract ChannelLDAP=26 token
	if _, err := lConn.Write(ldapdecoy.EncodeSearchRequest(3, rootNamingCtx, ldapdecoy.ScopeWholeSubtree, ldapdecoy.EncodeFilterPresent("objectClass"), nil)); err != nil {
		_ = lConn.Close()
		t.Fatalf("write LDAP directory SearchRequest: %v", err)
	}
	var ldapMintedTok string
	entryCount := 0
	for {
		msg, _, rerr := ldapdecoy.ReadMessage(lbr, ldapdecoy.MaxPacketBytes)
		if rerr != nil {
			_ = lConn.Close()
			t.Fatalf("read directory search response: %v", rerr)
		}
		if msg.OpTag == ldapdecoy.AppSearchResultEntry && msg.Entry != nil {
			entryCount++
			for _, attr := range msg.Entry.Attributes {
				for _, val := range attr.Values {
					if tok := scene.ExtractRawToken("hlk", val); tok != "" && ldapMintedTok == "" {
						ldapMintedTok = tok
					}
					for _, field := range strings.Fields(val) {
						if tok := scene.ExtractRawToken("hlk", strings.Trim(field, `"'.,;:`)); tok != "" && ldapMintedTok == "" {
							ldapMintedTok = tok
						}
					}
				}
			}
		} else if msg.OpTag == ldapdecoy.AppSearchResultDone {
			if msg.Result == nil || msg.Result.ResultCode != ldapdecoy.ResultSuccess {
				_ = lConn.Close()
				t.Fatalf("directory SearchResultDone error: %+v", msg.Result)
			}
			break
		}
	}
	if entryCount != 3 || !strings.HasPrefix(ldapMintedTok, "hlk_") {
		_ = lConn.Close()
		t.Fatalf("LDAP directory search entries=%d mintedTok=%q", entryCount, ldapMintedTok)
	}

	// Unbind and wait for server EOF so OnProbe (RecordLDAPProbe) finishes before verification.
	_, _ = lConn.Write(ldapdecoy.EncodeUnbindRequest(4))
	var eofBuf [1]byte
	_, _ = lConn.Read(eofBuf[:])
	_ = lConn.Close()

	// 3. Redeem ChannelLDAP=26 token on HTTP /api/v1/services -> 200 OK & verify-token.
	ldapRedeemReq, _ := http.NewRequest(http.MethodGet, base+"/api/v1/services", nil)
	ldapRedeemReq.Header.Set("Authorization", "Bearer "+ldapMintedTok)
	ldapRedeemReq.Header.Set("User-Agent", "cli-ldap-redeemer/1.0")
	ldapRedeemResp, err := client.Do(ldapRedeemReq)
	if err != nil {
		t.Fatalf("HTTP redeem ChannelLDAP token: %v", err)
	}
	_, _ = io.ReadAll(ldapRedeemResp.Body)
	_ = ldapRedeemResp.Body.Close()
	if ldapRedeemResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP redeem ChannelLDAP status=%d, want 200", ldapRedeemResp.StatusCode)
	}

	verifyToken := func(rawTok string, wantCh uint8, wantName string) {
		t.Helper()
		vtReq, _ := http.NewRequest(http.MethodPost, obsBase+"/control/verify-token", strings.NewReader(`{"token":"`+rawTok+`"}`))
		vtReq.Header.Set("Authorization", "Bearer "+testKey)
		vtReq.Header.Set("Content-Type", "application/json")
		vtResp, verr := client.Do(vtReq)
		if verr != nil {
			t.Fatalf("verify-token %s: %v", wantName, verr)
		}
		vtBody, _ := io.ReadAll(vtResp.Body)
		_ = vtResp.Body.Close()
		var tv struct {
			Valid     bool   `json:"valid"`
			ChannelID uint8  `json:"channel_id"`
			Channel   string `json:"channel"`
		}
		if err := json.Unmarshal(vtBody, &tv); err != nil || !tv.Valid || tv.ChannelID != wantCh || tv.Channel != wantName {
			t.Fatalf("unexpected verify-token for %s: status=%d err=%v body=%s", wantName, vtResp.StatusCode, err, string(vtBody))
		}
	}
	verifyToken(ldapMintedTok, scene.ChannelLDAP, "ldap")

	// 4. Dial live Memcached ASCII decoy: version + stats cachedump + set (carrying ldapPass) + get sensitive key -> ChannelMemcached=27 token.
	mcConn, err := net.DialTimeout("tcp", memcachedAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial Memcached decoy %s: %v", memcachedAddr, err)
	}
	_ = mcConn.SetDeadline(time.Now().Add(5 * time.Second))
	mcbr := bufio.NewReader(mcConn)

	// 4a. version
	if _, err := fmt.Fprint(mcConn, "version\r\n"); err != nil {
		_ = mcConn.Close()
		t.Fatalf("write Memcached version: %v", err)
	}
	verLine, err := mcbr.ReadString('\n')
	if err != nil || !strings.HasPrefix(verLine, "VERSION ") {
		_ = mcConn.Close()
		t.Fatalf("unexpected Memcached version reply: %q err=%v", verLine, err)
	}

	// 4b. stats cachedump 1 10 -> discover sensitive key
	if _, err := fmt.Fprint(mcConn, "stats cachedump 1 10\r\n"); err != nil {
		_ = mcConn.Close()
		t.Fatalf("write Memcached stats cachedump: %v", err)
	}
	var sensKey string
	for {
		line, rerr := mcbr.ReadString('\n')
		if rerr != nil {
			_ = mcConn.Close()
			t.Fatalf("read Memcached cachedump: %v", rerr)
		}
		trim := strings.TrimSpace(line)
		if trim == "END" {
			break
		}
		if strings.HasPrefix(trim, "ITEM ") {
			fields := strings.Fields(trim)
			if len(fields) >= 2 && strings.HasPrefix(fields[1], "session:") && sensKey == "" {
				sensKey = fields[1]
			}
		}
	}
	if sensKey == "" {
		_ = mcConn.Close()
		t.Fatal("Memcached stats cachedump did not expose session:* sensitive key")
	}

	// 4c. set client:cli-mc-e2e carrying ldapPass for cross-protocol attribution
	if _, err := fmt.Fprintf(mcConn, "set client:cli-mc-e2e 0 60 %d\r\n%s\r\n", len(ldapPass), ldapPass); err != nil {
		_ = mcConn.Close()
		t.Fatalf("write Memcached set: %v", err)
	}
	storedLine, err := mcbr.ReadString('\n')
	if err != nil || strings.TrimSpace(storedLine) != "STORED" {
		_ = mcConn.Close()
		t.Fatalf("unexpected Memcached set reply: %q err=%v", storedLine, err)
	}

	// 4d. get <sensKey> -> extract ChannelMemcached=27 token from JSON payload
	if _, err := fmt.Fprintf(mcConn, "get %s\r\n", sensKey); err != nil {
		_ = mcConn.Close()
		t.Fatalf("write Memcached get: %v", err)
	}
	valHdr, err := mcbr.ReadString('\n')
	if err != nil || !strings.HasPrefix(valHdr, "VALUE ") {
		_ = mcConn.Close()
		t.Fatalf("unexpected Memcached VALUE header: %q err=%v", valHdr, err)
	}
	hdrFields := strings.Fields(valHdr)
	if len(hdrFields) < 4 {
		_ = mcConn.Close()
		t.Fatalf("malformed Memcached VALUE header: %q", valHdr)
	}
	valLen, err := strconv.Atoi(hdrFields[3])
	if err != nil || valLen <= 0 || valLen > 16384 {
		_ = mcConn.Close()
		t.Fatalf("invalid Memcached VALUE len %q: %v", hdrFields[3], err)
	}
	valPayload := make([]byte, valLen+2)
	if _, err := io.ReadFull(mcbr, valPayload); err != nil {
		_ = mcConn.Close()
		t.Fatalf("read Memcached VALUE payload: %v", err)
	}
	endLine, err := mcbr.ReadString('\n')
	if err != nil || strings.TrimSpace(endLine) != "END" {
		_ = mcConn.Close()
		t.Fatalf("expected END after Memcached VALUE, got %q err=%v", endLine, err)
	}
	var mcDoc map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(valPayload[:valLen]), &mcDoc); err != nil {
		_ = mcConn.Close()
		t.Fatalf("unmarshal Memcached JSON payload: %v (raw=%q)", err, string(valPayload[:valLen]))
	}
	var mcMintedTok string
	for _, v := range mcDoc {
		if sv, ok := v.(string); ok {
			if tok := scene.ExtractRawToken("hlk", sv); tok != "" {
				mcMintedTok = tok
				break
			}
		}
	}
	if !strings.HasPrefix(mcMintedTok, "hlk_") {
		_ = mcConn.Close()
		t.Fatalf("Memcached get %s payload missing hlk_ HoneyToken: %s", sensKey, string(valPayload[:valLen]))
	}

	// quit and wait for server EOF so OnProbe (RecordMemcachedProbe) completes before verification.
	_, _ = fmt.Fprint(mcConn, "quit\r\n")
	_, _ = mcConn.Read(eofBuf[:])
	_ = mcConn.Close()

	// 5. Redeem ChannelMemcached=27 token on HTTP /api/v1/services -> 200 OK & verify-token.
	mcRedeemReq, _ := http.NewRequest(http.MethodGet, base+"/api/v1/services", nil)
	mcRedeemReq.Header.Set("Authorization", "Bearer "+mcMintedTok)
	mcRedeemReq.Header.Set("User-Agent", "cli-mc-redeemer/1.0")
	mcRedeemResp, err := client.Do(mcRedeemReq)
	if err != nil {
		t.Fatalf("HTTP redeem ChannelMemcached token: %v", err)
	}
	_, _ = io.ReadAll(mcRedeemResp.Body)
	_ = mcRedeemResp.Body.Close()
	if mcRedeemResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP redeem ChannelMemcached status=%d, want 200", mcRedeemResp.StatusCode)
	}
	verifyToken(mcMintedTok, scene.ChannelMemcached, "memcached")

	// 6. Run `ouroboros doctor` against the LIVE console (78 OpenMetrics families + 421 StrictAuthority).
	var docOut bytes.Buffer
	if err := run(ctx, []string{
		"doctor",
		"-scenario", scenarioFile,
		"-key-file", keyFile,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || docRep.FailCount != 0 {
		t.Fatalf("unexpected v8.1.0 doctor report: %+v", docRep)
	}

	// 7. Verify /control/metrics exposes 78 families with ldap=1 and memcached=1.
	mReq, _ := http.NewRequest(http.MethodGet, obsBase+"/control/metrics", nil)
	mReq.Header.Set("Authorization", "Bearer "+testKey)
	mResp, err := client.Do(mReq)
	if err != nil {
		t.Fatalf("GET /control/metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mText := string(mBody)
	typeLines := 0
	for _, line := range strings.Split(mText, "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			typeLines++
		}
	}
	if typeLines != 78 {
		t.Fatalf("OpenMetrics family count=%d, want 78", typeLines)
	}
	for _, want := range []string{
		"ouroboros_ldap_probes_total 1\n",
		"ouroboros_memcached_probes_total 1\n",
		`ouroboros_info{version="v8.1.0"`,
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 8. Graceful shutdown drains HTTP + Console + LDAP + Memcached cleanly and flushes OCSF v8.1.0 log.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with LDAP + Memcached decoys")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{`"v8.1.0"`, `"ldap_decoy"`, `"/ldap/search"`, `"LDAP"`, `"memcached_decoy"`, `"/memcached/set"`, `"MEMCACHED"`} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
}

func TestServeSecretsPlaneLiveDoctorAndForensicsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "console.key")
	logFile := filepath.Join(dir, "secrets-plane-ocsf.jsonl")
	const testKey = "SecretsPlaneV52EndToEndConsoleKey0123456789AB"
	if err := os.WriteFile(keyFile, []byte(testKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out syncBuffer
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", keyFile,
			"-trust-proxy",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase, _, _ = strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "#")
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup banner:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	// 1. Probe Vault, Consul, and etcd v3 decoy endpoints and extract channels 28..30 tokens.
	doHTTP := func(method, urlStr, xff, ua string, hdrs map[string]string, body string, wantCode int) []byte {
		t.Helper()
		var bodyRdr io.Reader
		if body != "" {
			bodyRdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyRdr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", xff)
		req.Header.Set("User-Agent", ua)
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlStr, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, urlStr, resp.StatusCode, wantCode, string(raw))
		}
		return raw
	}

	// Vault secret data -> ChannelVault=28
	vdRaw := doHTTP(http.MethodGet, base+"/v1/secret/data/prod/database", "198.51.100.210", "Vault/1.17.6", nil, "", http.StatusOK)
	var vdDoc struct {
		Data struct {
			Data struct {
				APIToken string `json:"api_token"`
			} `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(vdRaw, &vdDoc); err != nil || vdDoc.Data.Data.APIToken == "" {
		t.Fatalf("unexpected Vault response: err=%v body=%s", err, string(vdRaw))
	}
	vaultTok := vdDoc.Data.Data.APIToken

	// Consul KV -> ChannelConsul=29
	kvRaw := doHTTP(http.MethodGet, base+"/v1/kv/", "198.51.100.210", "Vault/1.17.6", nil, "", http.StatusOK)
	var kvItems []struct {
		Value string `json:"Value"`
	}
	if err := json.Unmarshal(kvRaw, &kvItems); err != nil || len(kvItems) == 0 {
		t.Fatalf("unexpected Consul KV response: err=%v body=%s", err, string(kvRaw))
	}
	var consulTok string
	for _, it := range kvItems {
		if dec, err := base64.StdEncoding.DecodeString(it.Value); err == nil {
			if s := strings.TrimSpace(string(dec)); strings.HasPrefix(s, "hlk_") {
				consulTok = s
				break
			}
		}
	}
	if consulTok == "" {
		t.Fatalf("missing ChannelConsul token in /v1/kv/: %s", string(kvRaw))
	}

	// etcd v3 KV range -> ChannelEtcd=30
	erRaw := doHTTP(http.MethodPost, base+"/v3/kv/range", "198.51.100.210", "Vault/1.17.6",
		map[string]string{"Content-Type": "application/json"}, `{"key":"Lw==","range_end":"MA=="}`, http.StatusOK)
	var erDoc struct {
		KVs []struct {
			Value string `json:"value"`
		} `json:"kvs"`
	}
	if err := json.Unmarshal(erRaw, &erDoc); err != nil || len(erDoc.KVs) == 0 {
		t.Fatalf("unexpected etcd response: err=%v body=%s", err, string(erRaw))
	}
	var etcdTok string
	for _, kv := range erDoc.KVs {
		if dec, err := base64.StdEncoding.DecodeString(kv.Value); err == nil {
			if s := strings.TrimSpace(string(dec)); strings.HasPrefix(s, "hlk_") {
				etcdTok = s
				break
			}
		}
	}
	if etcdTok == "" {
		t.Fatalf("missing ChannelEtcd token in /v3/kv/range: %s", string(erRaw))
	}

	// 2. Cross-worker redemption via X-Vault-Token, X-Consul-Token, and Bearer.
	doHTTP(http.MethodGet, base+"/v1/auth/token/lookup-self", "203.0.113.211", "vault-worker/1.0",
		map[string]string{"X-Vault-Token": vaultTok}, "", http.StatusOK)
	doHTTP(http.MethodGet, base+"/api/v1/services", "203.0.113.212", "consul-worker/1.0",
		map[string]string{"X-Consul-Token": consulTok}, "", http.StatusOK)
	doHTTP(http.MethodGet, base+"/api/v1/services", "203.0.113.213", "etcd-worker/1.0",
		map[string]string{"Authorization": "Bearer " + etcdTok}, "", http.StatusOK)

	// 3. Live `ouroboros doctor` against the running 78-family console.
	var docOut bytes.Buffer
	if err := run(ctx, []string{"doctor", "-key-file", keyFile, "-live-console", obsBase, "-json"}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 live check failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil || !docRep.Passed || docRep.Version != "v8.1.0" {
		t.Fatalf("unexpected v8.1.0 doctor report: err=%v rep=%+v", err, docRep)
	}

	// 4. Verify /control/metrics exposes 78 families with vault=2, consul=1, etcd=1.
	mBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "127.0.0.1", "prom/2.0",
		map[string]string{"Authorization": "Bearer " + testKey}, "", http.StatusOK)
	mText := string(mBody)
	typeLines := 0
	for _, line := range strings.Split(mText, "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			typeLines++
		}
	}
	if typeLines != 78 {
		t.Fatalf("OpenMetrics family count=%d, want 78", typeLines)
	}
	for _, want := range []string{
		"ouroboros_vault_probes_total 2\n",
		"ouroboros_consul_probes_total 1\n",
		"ouroboros_etcd_probes_total 1\n",
		`ouroboros_info{version="v8.1.0"`,
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q", want)
		}
	}

	// 5. Graceful shutdown and offline `ouroboros forensics` verification of T1555.006 & vault/consul/etcd protocols.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown")
	}

	var fOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "json"}, &fOut); err != nil {
		t.Fatalf("ouroboros forensics failed: %v", err)
	}
	fText := fOut.String()
	for _, want := range []string{`"T1555.006"`, `"vault"`, `"consul"`, `"etcd"`} {
		if !strings.Contains(fText, want) {
			t.Errorf("forensics JSON report missing %s:\n%s", want, fText)
		}
	}
}

func buildTestDefensePlanBytes(t *testing.T, dir string) (bundleDir string, planPath string, planBytes []byte) {
	t.Helper()
	const sampleAssessment = `{
  "schema": "zhuyin.assessment-bundle.v1",
  "run": {
    "sessionId": "11223344-5566-4777-8888-99aabbccddee",
    "runNumber": 1,
    "title": "Ouroboros v6.0.0 E2E Assessment",
    "mode": "auto",
    "runtime": "Test Harness",
    "status": "completed",
    "completedAt": "2026-12-28T10:00:00Z",
    "targets": ["https://shop.example.test"]
  },
  "assets": [
    {
      "id": "ASSET-01",
      "name": "Example Storefront",
      "type": "web_app",
      "addressOrPath": "https://shop.example.test/",
      "technology": ["nginx/1.26.1", "Go"],
      "notes": "Public catalog frontend"
    }
  ],
  "findings": [
    {
      "id": "VULN-V60-01",
      "title": "Reflected XSS in catalog search",
      "classification": {
        "severity": "medium",
        "confidence": "confirmed",
        "vulnType": "reflected_xss",
        "cwe": ["CWE-79"],
        "cvss": { "score": 6.1, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" }
      },
      "verificationGates": {
        "vulnerableComponentOrCode": true,
        "callChainReachable": "unknown",
        "dataFlowReachable": "unknown",
        "pocVerified": true,
        "sanitizerStatus": "unknown"
      },
      "affected": {
        "assetId": "ASSET-01",
        "location": "https://shop.example.test/catalog/search?q=test"
      },
      "description": {
        "summary": "Unencoded search parameter.",
        "mechanism": "Inline script interpolation.",
        "preconditions": ["Public catalog route reachable"]
      },
      "observedImpact": {
        "primaryImpact": "client_side_js_execution",
        "impactSummary": "Client script execution.",
        "attackVector": "network"
      },
      "reproduction": {
        "steps": ["GET https://shop.example.test/catalog/search?q=test"]
      },
      "evidence": [
        { "id": "EV-01", "kind": "http_response", "summary": "Verified XSS response", "excerpt": "GET /catalog/search", "sourcePath": "artifacts/xss.html" }
      ],
      "completenessTier": "basic_structured"
    }
  ]
}`
	raw, err := bridge.ParseAuto([]byte(sampleAssessment))
	if err != nil {
		t.Fatalf("bridge.ParseAuto: %v", err)
	}
	res, err := bridge.Compile(raw, bridge.CompileOptions{
		UpstreamAddr: "127.0.0.1:8080",
		OriginAddr:   "127.0.0.1:9000",
		Now:          time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("bridge.Compile: %v", err)
	}
	bundleDir = filepath.Join(dir, "bridge-out")
	if _, err := bridge.WriteArtifacts(res, bundleDir); err != nil {
		t.Fatalf("bridge.WriteArtifacts: %v", err)
	}
	planPath = filepath.Join(bundleDir, "defense-plan.json")
	planBytes, err = os.ReadFile(planPath)
	if err != nil {
		t.Fatalf("read defense-plan.json: %v", err)
	}
	return bundleDir, planPath, planBytes
}

func TestServeBundleCLIValidationAndStandaloneCluster(t *testing.T) {
	dir := t.TempDir()
	_, _, planBytes := buildTestDefensePlanBytes(t, dir)

	const (
		fedSecret    = "V60FedReuseKeyNeverLeak0123456789ABCDEFGH"
		bundleSecret = "V60BundleDedicatedKeyNeverLeak9876543210XY"
		consoleKey   = "V60StandaloneConsoleKey0123456789ABCDEFGH"
	)
	fedKeyFile := filepath.Join(dir, "fed.key")
	bundleKeyFile := filepath.Join(dir, "bundle.key")
	consoleKeyFile := filepath.Join(dir, "console.key")
	for p, val := range map[string]string{
		fedKeyFile:     fedSecret + "\n",
		bundleKeyFile:  bundleSecret + "\n",
		consoleKeyFile: consoleKey + "\n",
	} {
		if err := os.WriteFile(p, []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	metaFedSigned, rawFedSigned, err := bundle.Sign(planBytes, []byte(fedSecret), bundle.SignOptions{
		Revision: 3,
		Issuer:   "v60-standalone-ci",
		IssuedAt: time.Now().UTC().Add(-time.Minute),
		TTL:      48 * time.Hour,
	})
	if err != nil {
		t.Fatalf("bundle.Sign: %v", err)
	}
	bundleFile := filepath.Join(dir, "policy.bundle.json")
	if err := bundle.WriteFileAtomic(bundleFile, rawFedSigned, 0o644); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}

	// 1. Strict CLI configuration error exit codes (exit 2).
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"bundle-key-without-file", []string{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-bundle-key-file", bundleKeyFile}},
		{"bundle-file-without-any-key", []string{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-bundle-file", bundleFile}},
		{"unused-fed-key-with-dedicated-bundle-key", []string{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-bundle-file", bundleFile, "-bundle-key-file", bundleKeyFile, "-fed-key-file", fedKeyFile}},
	} {
		var out bytes.Buffer
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := run(ctx, tc.args, &out)
		if exitCodeOf(err) != 2 {
			t.Errorf("%s: exitCode=%d (err=%v), want 2", tc.name, exitCodeOf(err), err)
		}
	}

	// 2. Startup verification failure on wrong key and tampered bundle.
	{
		var out bytes.Buffer
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := run(ctx, []string{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-bundle-file", bundleFile, "-bundle-key-file", bundleKeyFile}, &out)
		if err == nil {
			t.Fatal("expected serve to fail startup with mismatched -bundle-key-file")
		}
		if strings.Contains(err.Error(), bundleSecret) || strings.Contains(out.String(), bundleSecret) {
			t.Fatal("bundle secret leaked on startup failure")
		}
	}
	{
		tampered := append([]byte(nil), rawFedSigned...)
		tampered[len(tampered)-2] ^= 0x01
		tamperedFile := filepath.Join(dir, "tampered.bundle.json")
		if err := os.WriteFile(tamperedFile, tampered, 0o644); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := run(ctx, []string{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-bundle-file", tamperedFile, "-fed-key-file", fedKeyFile}, &out); err == nil {
			t.Fatal("expected serve to reject tampered bundle at startup")
		}
	}

	// 3. Standalone mode (NO -fed-listen) WITH -bundle-file reusing -fed-key-file:
	//    GET /control/cluster MUST still expose ClusterProvider (federation.enabled=false + published bundle metadata).
	client := &http.Client{Timeout: 5 * time.Second}
	{
		var out syncBuffer
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- run(ctx, []string{
				"serve",
				"-listen", "127.0.0.1:0",
				"-console", "127.0.0.1:0",
				"-key-file", consoleKeyFile,
				"-bundle-file", bundleFile,
				"-fed-key-file", fedKeyFile,
				"-node-id", "standalone-bndl-node",
			}, &out)
		}()

		var obsBase string
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			text := out.String()
			if strings.Contains(text, "Synthetic active-defense decoy only.") {
				for _, line := range strings.Split(text, "\n") {
					if strings.HasPrefix(line, "Observer (loopback-only): ") {
						obsBase = strings.TrimRight(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "/")
					}
				}
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if obsBase == "" {
			cancel()
			t.Fatalf("failed to parse standalone observer URL:\n%s", out.String())
		}
		if strings.Contains(out.String(), fedSecret) || strings.Contains(out.String(), consoleKey) {
			cancel()
			t.Fatalf("secret leaked in standalone startup output")
		}

		req, _ := http.NewRequest(http.MethodGet, obsBase+"/control/cluster", nil)
		req.Header.Set("Authorization", "Bearer "+consoleKey)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("GET /control/cluster: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			cancel()
			t.Fatalf("GET /control/cluster status=%d body=%s", resp.StatusCode, string(body))
		}
		var st console.ClusterState
		if err := json.Unmarshal(body, &st); err != nil {
			cancel()
			t.Fatalf("unmarshal ClusterState: %v", err)
		}
		if st.SchemaVersion != console.ClusterSchemaVersion || st.Build != "v8.1.0" || st.NodeID != "standalone-bndl-node" {
			t.Errorf("unexpected standalone header fields: %+v", st)
		}
		if st.Federation.Enabled || st.Federation.Peers == nil || len(st.Federation.Peers) != 0 {
			t.Errorf("expected standalone federation disabled with empty peers slice, got %+v", st.Federation)
		}
		if !st.Bundle.Published || st.Bundle.Revision != 3 || st.Bundle.BundleID != metaFedSigned.BundleID ||
			st.Bundle.Issuer != "v60-standalone-ci" || st.Bundle.KeyID != metaFedSigned.KeyID ||
			st.Bundle.PolicySHA256 != metaFedSigned.PolicySHA256 || st.Bundle.ETag == "" ||
			st.Bundle.SizeBytes != len(rawFedSigned) || st.Bundle.PublishedAt == "" {
			t.Errorf("unexpected standalone bundle metadata: %+v", st.Bundle)
		}
		for _, sec := range []string{fedSecret, consoleKey, metaFedSigned.SignatureHex} {
			if strings.Contains(string(body), sec) {
				t.Errorf("secret leaked in /control/cluster JSON")
			}
		}

		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("standalone shutdown error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("standalone shutdown timed out")
		}
	}

	// 4. Federation enabled with -bundle-file reusing -fed-key-file (no -bundle-key-file):
	//    GET /federation/bundle authenticates with fedKey!
	{
		var out syncBuffer
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- run(ctx, []string{
				"serve",
				"-listen", "127.0.0.1:0",
				"-console", "off",
				"-fed-listen", "127.0.0.1:0",
				"-fed-key-file", fedKeyFile,
				"-bundle-file", bundleFile,
				"-node-id", "reuse-fed-key-node",
			}, &out)
		}()

		var fedAddr string
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			text := out.String()
			if strings.Contains(text, "Synthetic active-defense decoy only.") {
				for _, line := range strings.Split(text, "\n") {
					if strings.HasPrefix(line, "Federation: ") {
						for _, fld := range strings.Fields(strings.TrimPrefix(line, "Federation: ")) {
							if strings.HasPrefix(fld, "listen=") {
								fedAddr = strings.TrimPrefix(fld, "listen=")
							}
						}
					}
				}
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if fedAddr == "" || fedAddr == "off" {
			cancel()
			t.Fatalf("failed to parse federation listen addr:\n%s", out.String())
		}

		ts, sig := federation.SignBundleRequest([]byte(fedSecret), time.Now().UTC())
		req, _ := http.NewRequest(http.MethodGet, "http://"+fedAddr+federation.BundlePath, nil)
		req.Header.Set(federation.TimestampHeader, ts)
		req.Header.Set(federation.SignatureHeader, sig)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("GET /federation/bundle with reused fed key: %v", err)
		}
		gotRaw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !bytes.Equal(gotRaw, rawFedSigned) {
			cancel()
			t.Fatalf("GET /federation/bundle reuse fed key: status=%d len=%d want=%d", resp.StatusCode, len(gotRaw), len(rawFedSigned))
		}

		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("fed-key-reuse shutdown error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("fed-key-reuse shutdown timed out")
		}
	}
}

func TestServeSignedBundleClusterPlaneSIGHUPAndDoctorV600EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, planBytes := buildTestDefensePlanBytes(t, dir)

	const (
		consoleKey   = "V60ClusterConsoleKeyNeverLeak0123456789ABCD"
		fedSecret    = "V60ClusterFedKeyNeverLeak0123456789ABCDEFGH"
		bundleSecret = "V60ClusterBundleKeyNeverLeak9876543210ZYXWV"
	)
	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	bundleKeyFile := filepath.Join(dir, "bundle.key")
	for p, val := range map[string]string{
		consoleKeyFile: consoleKey + "\n",
		fedKeyFile:     fedSecret + "\n",
		bundleKeyFile:  bundleSecret + "\n",
	} {
		if err := os.WriteFile(p, []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const cleanScenario = `{
  "version": "v60-e2e-v1",
  "product": "Meridian Clearing Fabric",
  "org": "Meridian Treasury Operations",
  "domain": "meridian-v60.internal",
  "server_header": "nginx/1.26.1",
  "token_prefix": "mv60",
  "cookie_name": "mv60_sess",
  "seed": 60601,
  "deep_loop_depth": 4,
  "regions": ["us-east-1", "eu-west-1"],
  "tiers": ["edge-clearing", "ledger-quorum", "treasury-root"],
  "services": [
    {
      "slug": "ledger-gw",
      "name": "Core Ledger Settlement Gateway",
      "owner": "clearing-platform",
      "port": 8443,
      "summary": "Routes ISO 20022 clearing batches."
    },
    {
      "slug": "vault-hsm",
      "name": "PKCS11 HSM Signing Broker",
      "owner": "cryptography-ops",
      "port": 8200,
      "summary": "Manages dual-custody HSM key wrapping."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-clearing-relay",
      "role": "settlement-bot",
      "scope": "read:services read:ledgers"
    }
  ]
}`
	scenarioFile := filepath.Join(dir, "clean-scenario.json")
	if err := os.WriteFile(scenarioFile, []byte(cleanScenario), 0o644); err != nil {
		t.Fatal(err)
	}

	// Generate a clean TLS cert/key pair (>72h valid, zero OpSec markers) for 8/8 doctor verification.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(60001),
		Subject: pkix.Name{
			CommonName:   "edge.meridian-v60.internal",
			Organization: []string{"Meridian Treasury Operations"},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"edge.meridian-v60.internal"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "server.crt")
	tlsKeyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	// Sign Revision 1 and Revision 2 bundles using dedicated bundleSecret (distinct from fedSecret).
	rev1Meta, rev1Raw, err := bundle.Sign(planBytes, []byte(bundleSecret), bundle.SignOptions{
		Revision:      1,
		Issuer:        "meridian-release-ci",
		ScenarioBytes: []byte(cleanScenario),
		IssuedAt:      nowUTC.Add(-2 * time.Minute),
		TTL:           72 * time.Hour,
	})
	if err != nil {
		t.Fatalf("bundle.Sign rev 1: %v", err)
	}
	rev2Meta, rev2Raw, err := bundle.Sign(planBytes, []byte(bundleSecret), bundle.SignOptions{
		Revision:      2,
		Issuer:        "meridian-release-ci-v2",
		ScenarioBytes: []byte(cleanScenario),
		IssuedAt:      nowUTC.Add(-time.Minute),
		TTL:           96 * time.Hour,
	})
	if err != nil {
		t.Fatalf("bundle.Sign rev 2: %v", err)
	}

	bundleFile := filepath.Join(dir, "active.bundle.json")
	if err := bundle.WriteFileAtomic(bundleFile, rev1Raw, 0o644); err != nil {
		t.Fatalf("write initial rev1 bundle: %v", err)
	}

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-scenario", scenarioFile,
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-fed-listen", "127.0.0.1:0",
			"-fed-key-file", fedKeyFile,
			"-node-id", "node-v60-bundle",
			"-bundle-file", bundleFile,
			"-bundle-key-file", bundleKeyFile,
			"-delay-min", "0s",
			"-delay-max", "0s",
		}, &out)
	}()

	var obsBase, fedAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					obsBase = strings.TrimRight(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "/")
				case strings.HasPrefix(line, "Federation: "):
					for _, fld := range strings.Fields(strings.TrimPrefix(line, "Federation: ")) {
						if strings.HasPrefix(fld, "listen=") {
							fedAddr = strings.TrimPrefix(fld, "listen=")
						}
					}
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if obsBase == "" || fedAddr == "" || fedAddr == "off" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}
	banner := out.String()
	if !strings.Contains(banner, "Signed Bundle: id="+rev1Meta.BundleID+" rev=1 key_id="+rev1Meta.KeyID) {
		t.Fatalf("startup banner missing Signed Bundle summary:\n%s", banner)
	}
	for _, sec := range []string{consoleKey, fedSecret, bundleSecret, rev1Meta.SignatureHex} {
		if strings.Contains(banner, sec) {
			t.Fatalf("secret leaked in startup banner")
		}
	}

	client := &http.Client{Timeout: 5 * time.Second}
	bundleURL := "http://" + fedAddr + federation.BundlePath
	clusterURL := obsBase + "/control/cluster"

	// 1. GET /federation/bundle: unauthenticated -> 401 (zero ETag/revision/id leak).
	unauthResp, err := client.Get(bundleURL)
	if err != nil {
		t.Fatalf("unauth GET /federation/bundle: %v", err)
	}
	_, _ = io.ReadAll(unauthResp.Body)
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET /federation/bundle status=%d, want 401", unauthResp.StatusCode)
	}
	if unauthResp.Header.Get("ETag") != "" || unauthResp.Header.Get(federation.BundleRevisionHeader) != "" || unauthResp.Header.Get(federation.BundleIDHeader) != "" {
		t.Fatalf("unauth 401 response leaked bundle headers: %+v", unauthResp.Header)
	}

	// 2. GET /federation/bundle signed with fedSecret (wrong because dedicated bundleSecret was configured!) -> 401.
	{
		ts, sig := federation.SignBundleRequest([]byte(fedSecret), time.Now().UTC())
		req, _ := http.NewRequest(http.MethodGet, bundleURL, nil)
		req.Header.Set(federation.TimestampHeader, ts)
		req.Header.Set(federation.SignatureHeader, sig)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("wrong-key GET /federation/bundle: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("fed-key GET /federation/bundle status=%d, want 401 (bundle auth key must be bundleSecret)", resp.StatusCode)
		}
	}

	fetchBundle := func(ifNoneMatch string) (*http.Response, []byte) {
		t.Helper()
		ts, sig := federation.SignBundleRequest([]byte(bundleSecret), time.Now().UTC())
		req, _ := http.NewRequest(http.MethodGet, bundleURL, nil)
		req.Header.Set(federation.TimestampHeader, ts)
		req.Header.Set(federation.SignatureHeader, sig)
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("signed GET /federation/bundle: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, body
	}

	// 3. GET /federation/bundle signed with bundleSecret -> 200 OK + exact Rev 1 bytes + headers, then 304 Not Modified.
	bResp1, bBody1 := fetchBundle("")
	if bResp1.StatusCode != http.StatusOK || !bytes.Equal(bBody1, rev1Raw) {
		t.Fatalf("GET /federation/bundle rev1: status=%d len=%d want=%d", bResp1.StatusCode, len(bBody1), len(rev1Raw))
	}
	rev1ETag := bResp1.Header.Get("ETag")
	if rev1ETag == "" || bResp1.Header.Get(federation.BundleRevisionHeader) != "1" || bResp1.Header.Get(federation.BundleIDHeader) != rev1Meta.BundleID {
		t.Fatalf("unexpected rev1 bundle headers: etag=%q rev=%q id=%q",
			rev1ETag, bResp1.Header.Get(federation.BundleRevisionHeader), bResp1.Header.Get(federation.BundleIDHeader))
	}
	bResp304, bBody304 := fetchBundle(rev1ETag)
	if bResp304.StatusCode != http.StatusNotModified || len(bBody304) != 0 || bResp304.Header.Get("ETag") != rev1ETag {
		t.Fatalf("GET /federation/bundle conditional 304 failed: status=%d bodyLen=%d etag=%q",
			bResp304.StatusCode, len(bBody304), bResp304.Header.Get("ETag"))
	}

	fetchCluster := func(ifNoneMatch string) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, clusterURL, nil)
		req.Header.Set("Authorization", "Bearer "+consoleKey)
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET /control/cluster: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, body
	}

	// 4. GET /control/cluster: unauthenticated -> 401; authenticated -> 200 with federation + Rev 1 bundle metadata, then 304.
	if r, err := client.Get(clusterURL); err != nil {
		t.Fatalf("unauth GET /control/cluster: %v", err)
	} else {
		_, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth GET /control/cluster status=%d, want 401", r.StatusCode)
		}
	}

	cResp1, cBody1 := fetchCluster("")
	if cResp1.StatusCode != http.StatusOK {
		t.Fatalf("GET /control/cluster status=%d body=%s", cResp1.StatusCode, string(cBody1))
	}
	var st1 console.ClusterState
	if err := json.Unmarshal(cBody1, &st1); err != nil {
		t.Fatalf("unmarshal ClusterState rev1: %v", err)
	}
	if st1.SchemaVersion != console.ClusterSchemaVersion || st1.Build != "v8.1.0" || st1.NodeID != "node-v60-bundle" {
		t.Fatalf("unexpected cluster identity: %+v", st1)
	}
	if !st1.Federation.Enabled || st1.Federation.NodeID != "node-v60-bundle" || st1.Federation.ListenAddr != fedAddr || st1.Federation.AuthFailures < 2 || st1.Federation.Peers == nil {
		t.Fatalf("unexpected federation cluster summary: %+v", st1.Federation)
	}
	if !st1.Bundle.Published ||
		st1.Bundle.Revision != 1 ||
		st1.Bundle.BundleID != rev1Meta.BundleID ||
		st1.Bundle.Issuer != "meridian-release-ci" ||
		st1.Bundle.KeyID != rev1Meta.KeyID ||
		st1.Bundle.IssuedAt != rev1Meta.IssuedAt ||
		st1.Bundle.ExpiresAt != rev1Meta.ExpiresAt ||
		st1.Bundle.PolicySHA256 != rev1Meta.PolicySHA256 ||
		st1.Bundle.ETag != rev1ETag ||
		st1.Bundle.SizeBytes != len(rev1Raw) ||
		st1.Bundle.PublishedAt == "" {
		t.Fatalf("unexpected rev1 ClusterBundle metadata: %+v", st1.Bundle)
	}
	for _, sec := range []string{consoleKey, fedSecret, bundleSecret, rev1Meta.SignatureHex} {
		if strings.Contains(string(cBody1), sec) {
			t.Fatalf("secret leaked in GET /control/cluster response")
		}
	}
	cTag1 := cResp1.Header.Get("ETag")
	cResp304, _ := fetchCluster(cTag1)
	if cResp304.StatusCode != http.StatusNotModified {
		t.Fatalf("GET /control/cluster conditional status=%d, want 304", cResp304.StatusCode)
	}

	// 5. Real SIGHUP hot reload on POSIX: Rev 1 -> Rev 2 (ok), Rollback to Rev 1 (fail-safe), Tampered (fail-safe), Idempotent Rev 2 (ok).
	if runtime.GOOS != "windows" {
		selfProc, err := os.FindProcess(os.Getpid())
		if err != nil {
			t.Fatalf("os.FindProcess: %v", err)
		}

		// 5a. Upgrade to Rev 2 via atomic file replacement + SIGHUP.
		if err := bundle.WriteFileAtomic(bundleFile, rev2Raw, 0o644); err != nil {
			t.Fatalf("write rev2 bundle: %v", err)
		}
		if err := selfProc.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("send SIGHUP (rev2): %v", err)
		}

		var st2 console.ClusterState
		reloadDeadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(reloadDeadline) {
			_, body := fetchCluster("")
			_ = json.Unmarshal(body, &st2)
			if st2.Bundle.Revision == 2 && st2.Bundle.BundleID == rev2Meta.BundleID {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if st2.Bundle.Revision != 2 || st2.Bundle.BundleID != rev2Meta.BundleID || st2.Bundle.Issuer != "meridian-release-ci-v2" || st2.Bundle.ETag == rev1ETag {
			t.Fatalf("SIGHUP upgrade to rev2 failed: %+v\nlogs:\n%s", st2.Bundle, out.String())
		}

		bResp2, bBody2 := fetchBundle(rev1ETag)
		if bResp2.StatusCode != http.StatusOK || !bytes.Equal(bBody2, rev2Raw) ||
			bResp2.Header.Get(federation.BundleRevisionHeader) != "2" ||
			bResp2.Header.Get(federation.BundleIDHeader) != rev2Meta.BundleID {
			t.Fatalf("GET /federation/bundle after SIGHUP rev2 mismatch: status=%d rev=%q id=%q",
				bResp2.StatusCode, bResp2.Header.Get(federation.BundleRevisionHeader), bResp2.Header.Get(federation.BundleIDHeader))
		}

		// 5b. Rollback to Rev 1 -> Fail-Safe keeps Rev 2 published!
		errCountBefore := strings.Count(out.String(), "Bundle Reload: status=error")
		if err := bundle.WriteFileAtomic(bundleFile, rev1Raw, 0o644); err != nil {
			t.Fatalf("write rollback rev1 bundle: %v", err)
		}
		if err := selfProc.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("send SIGHUP (rollback): %v", err)
		}
		waitErrDeadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(waitErrDeadline) {
			if strings.Count(out.String(), "Bundle Reload: status=error") > errCountBefore {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if strings.Count(out.String(), "Bundle Reload: status=error") <= errCountBefore {
			t.Fatalf("expected rollback SIGHUP error log:\n%s", out.String())
		}
		bAfterRollback, bBodyRollback := fetchBundle("")
		if bAfterRollback.StatusCode != http.StatusOK || !bytes.Equal(bBodyRollback, rev2Raw) || bAfterRollback.Header.Get(federation.BundleRevisionHeader) != "2" {
			t.Fatalf("rollback SIGHUP corrupted active bundle: status=%d rev=%q", bAfterRollback.StatusCode, bAfterRollback.Header.Get(federation.BundleRevisionHeader))
		}

		// 5c. Tampered file + SIGHUP -> Fail-Safe keeps Rev 2 published!
		errCountBefore = strings.Count(out.String(), "Bundle Reload: status=error")
		if err := bundle.WriteFileAtomic(bundleFile, []byte(`{"schema_version":"ouroboros-bundle-v1","tampered":true}`), 0o644); err != nil {
			t.Fatalf("write tampered bundle: %v", err)
		}
		if err := selfProc.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("send SIGHUP (tampered): %v", err)
		}
		waitErrDeadline = time.Now().Add(4 * time.Second)
		for time.Now().Before(waitErrDeadline) {
			if strings.Count(out.String(), "Bundle Reload: status=error") > errCountBefore {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if strings.Count(out.String(), "Bundle Reload: status=error") <= errCountBefore {
			t.Fatalf("expected tampered SIGHUP error log:\n%s", out.String())
		}
		_, cAfterTamper := fetchCluster("")
		var stAfterTamper console.ClusterState
		if err := json.Unmarshal(cAfterTamper, &stAfterTamper); err != nil || stAfterTamper.Bundle.Revision != 2 || stAfterTamper.Bundle.BundleID != rev2Meta.BundleID {
			t.Fatalf("tampered SIGHUP altered ClusterBundle: err=%v bundle=%+v", err, stAfterTamper.Bundle)
		}

		// 5d. Restore Rev 2 + idempotent SIGHUP -> succeeds and leaves valid bundle on disk for doctor check.
		okCountBefore := strings.Count(out.String(), "Bundle Reload: status=ok")
		if err := bundle.WriteFileAtomic(bundleFile, rev2Raw, 0o644); err != nil {
			t.Fatalf("restore rev2 bundle: %v", err)
		}
		if err := selfProc.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("send SIGHUP (idempotent rev2): %v", err)
		}
		waitOkDeadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(waitOkDeadline) {
			if strings.Count(out.String(), "Bundle Reload: status=ok") > okCountBefore {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if strings.Count(out.String(), "Bundle Reload: status=ok") <= okCountBefore {
			t.Fatalf("expected idempotent rev2 SIGHUP ok log:\n%s", out.String())
		}
	}

	// 6. Run `ouroboros doctor` with ALL 8 targets (including -bundle-file & -bundle-key-file) against live v8.1.0 console -> 8/8 PASS!
	var docOut bytes.Buffer
	if err := run(ctx, []string{
		"doctor",
		"-scenario", scenarioFile,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-bundle-file", bundleFile,
		"-bundle-key-file", bundleKeyFile,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor 8-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal 8-check doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 8 || docRep.PassCount != 8 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 8/8 PASS v8.1.0 doctor report, got %+v\nraw=%s", docRep, docOut.String())
	}
	if docRep.Checks[7].Name != "signed_bundle_audit" || !docRep.Checks[7].Passed || docRep.Checks[7].Severity != doctor.SeverityPass {
		t.Fatalf("unexpected 8th doctor check: %+v", docRep.Checks[7])
	}
	for _, sec := range []string{consoleKey, fedSecret, bundleSecret, rev1Meta.SignatureHex, rev2Meta.SignatureHex} {
		if strings.Contains(docOut.String(), sec) {
			t.Fatalf("secret leaked in 8-check doctor JSON")
		}
	}

	// 6b. Missing pair (-bundle-file without -bundle-key-file) -> exit 1 with 8th check FAIL.
	var docPairFail bytes.Buffer
	pairErr := run(ctx, []string{"doctor", "-bundle-file", bundleFile, "-json"}, &docPairFail)
	if exitCodeOf(pairErr) != 1 {
		t.Fatalf("doctor -bundle-file without -bundle-key-file exit=%d (err=%v), want 1", exitCodeOf(pairErr), pairErr)
	}

	// 7. Graceful shutdown cleans up HTTP, Console, Federation, and SIGHUP goroutine cleanly.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with signed bundle + SIGHUP")
	}
	for _, sec := range []string{consoleKey, fedSecret, bundleSecret} {
		if strings.Contains(out.String(), sec) {
			t.Fatalf("secret leaked in full serve output")
		}
	}
}

func TestToEngineAMQPProbe(t *testing.T) {
	claims := scene.TokenClaims{
		CampaignID: "0123456789ab",
		TokenID:    "ht-01234567-0001",
		Channel:    scene.ChannelEnv,
		Depth:      2,
	}
	p := amqpdecoy.Probe{
		RemoteAddr:     "203.0.113.55:44123",
		IP:             "203.0.113.55",
		ClientProduct:  "pika",
		ClientPlatform: "Python 3.12",
		ConnectionName: "worker-amqp-01",
		Mechanism:      "PLAIN",
		Username:       "svc-relay",
		VHost:          "/prod",
		AuthAttempted:  true,
		QueuesAccessed: []string{"meridian.credential.sync"},
		Operations:     []string{"Connection.Start-Ok", "Basic.Get", "Basic.Publish"},
		FramesSeen:     9,
		WriteAttempted: true,
		TokenIssued:    "ht-01234567-0002",
		IssuedTokens: []amqpdecoy.IssuedToken{
			{TokenID: "ht-01234567-0002", Slot: "amqp:meridian.credential.sync", Channel: scene.ChannelAMQP, Depth: 2},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "amqp-client/worker-amqp-01",
		ForgedToken:     false,
		BytesRead:       512,
		BytesWritten:    1024,
		StallMS:         42,
	}
	got := toEngineAMQPProbe(p)
	if got.RemoteIP != "203.0.113.55" ||
		got.ClientProduct != "pika" ||
		got.ClientPlatform != "Python 3.12" ||
		got.ConnectionName != "worker-amqp-01" ||
		got.Mechanism != "PLAIN" ||
		got.Username != "svc-relay" ||
		got.VHost != "/prod" ||
		!got.AuthAttempted ||
		len(got.Operations) != 3 ||
		len(got.QueuesAccessed) != 1 ||
		got.FramesSeen != 9 ||
		!got.WriteAttempted ||
		got.TokenIssued != "ht-01234567-0002" ||
		len(got.IssuedTokens) != 1 ||
		got.IssuedTokens[0].TokenID != "ht-01234567-0002" ||
		got.IssuedTokens[0].Channel != scene.ChannelAMQP ||
		!got.TokenRedeemed ||
		got.TokenFormat != scene.TokenFormatBearer ||
		got.TokenEpochLag != 1 ||
		got.RedeemedClaims != claims ||
		got.RedeemedChannel != "env" ||
		got.RedeemedWorker != "amqp-client/worker-amqp-01" ||
		got.ForgedToken ||
		got.BytesRead != 512 ||
		got.BytesWritten != 1024 ||
		got.StallMS != 42 {
		t.Fatalf("toEngineAMQPProbe mismatch: %+v", got)
	}

	// Fallback to RemoteAddr when IP is empty.
	p2 := amqpdecoy.Probe{RemoteAddr: "198.51.100.9:5672", ForgedToken: true}
	got2 := toEngineAMQPProbe(p2)
	if got2.RemoteIP != "198.51.100.9:5672" || !got2.ForgedToken {
		t.Fatalf("toEngineAMQPProbe fallback mismatch: %+v", got2)
	}
}

func TestServeAMQPSearchDoctorAndForensicsV610EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, _ := buildTestDefensePlanBytes(t, dir)

	const (
		consoleKey = "V61AMQPSearchConsoleKeyNeverLeak0123456789AB"
		fedSecret  = "V61AMQPSearchFedKeyNeverLeak0123456789ABCDEF"
	)
	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	logFile := filepath.Join(dir, "v61-e2e.ocsf.jsonl")
	for p, val := range map[string]string{
		consoleKeyFile: consoleKey + "\n",
		fedKeyFile:     fedSecret + "\n",
	} {
		if err := os.WriteFile(p, []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const cleanScenario = `{
  "version": "v61-e2e-v1",
  "product": "Meridian Clearing Fabric",
  "org": "Meridian Treasury Operations",
  "domain": "meridian-v61.internal",
  "server_header": "nginx/1.26.1",
  "token_prefix": "mv61",
  "cookie_name": "mv61_sess",
  "seed": 61610,
  "deep_loop_depth": 4,
  "regions": ["us-east-1", "eu-west-1"],
  "tiers": ["edge-clearing", "ledger-quorum", "treasury-root"],
  "services": [
    {
      "slug": "ledger-gw",
      "name": "Core Ledger Settlement Gateway",
      "owner": "clearing-platform",
      "port": 8443,
      "summary": "Routes ISO 20022 clearing batches."
    },
    {
      "slug": "queue-broker",
      "name": "Settlement Message Broker",
      "owner": "messaging-ops",
      "port": 5672,
      "summary": "Dispatches clearing and audit jobs."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-clearing-relay",
      "role": "settlement-bot",
      "scope": "read:services read:queues"
    }
  ]
}`
	scenarioFile := filepath.Join(dir, "clean-v61-scenario.json")
	if err := os.WriteFile(scenarioFile, []byte(cleanScenario), 0o644); err != nil {
		t.Fatal(err)
	}

	// Clean PEM TLS cert/key (>72h valid, zero OpSec markers) for full 7/7 doctor verification.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(61001),
		Subject: pkix.Name{
			CommonName:   "mq.meridian-v61.internal",
			Organization: []string{"Meridian Treasury Operations"},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"mq.meridian-v61.internal"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "server.crt")
	tlsKeyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-scenario", scenarioFile,
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-amqp-listen", "127.0.0.1:0",
			"-trust-proxy",
			"-delay-min", "0s",
			"-delay-max", "0s",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, amqpAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase, _, _ = strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "#")
				case strings.HasPrefix(line, "AMQP Decoy: "):
					amqpAddr = strings.TrimSpace(strings.TrimPrefix(line, "AMQP Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || amqpAddr == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	doHTTP := func(method, urlStr, xff, ua string, hdrs map[string]string, body string, wantCode int) (*http.Response, []byte) {
		t.Helper()
		var bodyRdr io.Reader
		if body != "" {
			bodyRdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyRdr)
		if err != nil {
			t.Fatal(err)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlStr, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, urlStr, resp.StatusCode, wantCode, string(raw))
		}
		return resp, raw
	}

	// 1. Worker 1 steals AMQP_URL and ELASTICSEARCH_URL from /.env.
	_, envBody := doHTTP(http.MethodGet, base+"/.env", "198.51.100.61", "curl/8.8.0", nil, "", http.StatusOK)
	var amqpUser, amqpPass, amqpVHost, esPass string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "AMQP_URL=") {
			u, err := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "AMQP_URL=")))
			if err != nil || u.User == nil {
				t.Fatalf("parse AMQP_URL: %v (%s)", err, line)
			}
			amqpUser = u.User.Username()
			amqpPass, _ = u.User.Password()
			amqpVHost = u.Path
		}
		if strings.HasPrefix(line, "ELASTICSEARCH_URL=") {
			u, err := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "ELASTICSEARCH_URL=")))
			if err != nil || u.User == nil {
				t.Fatalf("parse ELASTICSEARCH_URL: %v (%s)", err, line)
			}
			esPass, _ = u.User.Password()
		}
	}
	if amqpUser == "" || !strings.HasPrefix(amqpPass, "mv61_") || !strings.HasPrefix(esPass, "mv61_") {
		t.Fatalf("missing AMQP_URL / ELASTICSEARCH_URL tokens in /.env:\n%s", string(envBody))
	}
	if amqpVHost == "" {
		amqpVHost = "/"
	}

	// 2. Worker 2 dials live AMQP 0-9-1 decoy: handshake + PLAIN auth (redeeming ChannelEnv) +
	// Queue.Declare + Basic.Get (minting ChannelAMQP=31) + Basic.Publish (WriteAttempted) + Close.
	amqpConn, err := net.DialTimeout("tcp", amqpAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial AMQP decoy %s: %v", amqpAddr, err)
	}
	_ = amqpConn.SetDeadline(time.Now().Add(5 * time.Second))
	abr := bufio.NewReaderSize(amqpConn, 8192)
	readAMQPMethod := func() (uint16, uint16, uint16, []byte) {
		t.Helper()
		f, _, err := amqpdecoy.ReadFrame(abr, amqpdecoy.MaxFramePayloadBytes)
		if err != nil {
			t.Fatalf("amqp ReadFrame: %v", err)
		}
		if f.Type != amqpdecoy.FrameMethod {
			t.Fatalf("expected AMQP FrameMethod, got type=%d", f.Type)
		}
		cid, mid, args, err := amqpdecoy.DecodeMethodHeader(f.Payload)
		if err != nil {
			t.Fatalf("amqp DecodeMethodHeader: %v", err)
		}
		return f.Channel, cid, mid, args
	}

	if _, err := amqpConn.Write(amqpdecoy.ProtocolHeader[:]); err != nil {
		t.Fatalf("write AMQP header: %v", err)
	}
	ch, cid, mid, args := readAMQPMethod()
	if ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionStart || len(args) < 2 {
		t.Fatalf("expected Connection.Start (0,10,10), got (%d,%d,%d)", ch, cid, mid)
	}
	serverProps, _, err := amqpdecoy.ParseFieldTable(args[2:])
	if err != nil {
		t.Fatalf("ParseFieldTable(Connection.Start): %v", err)
	}
	if cluster, _ := serverProps["cluster_name"].(string); cluster != "rabbit@mq.meridian-v61.internal" {
		t.Fatalf("unexpected AMQP cluster_name: %q", cluster)
	}

	clientProps := map[string]any{
		"connection_name": "cli-amqp-v61-e2e",
		"product":         "pika",
		"platform":        "Python 3.12",
	}
	if _, err := amqpConn.Write(amqpdecoy.EncodeConnectionStartOk(clientProps, "PLAIN", amqpdecoy.EncodePLAINResponse(amqpUser, amqpPass), "en_US")); err != nil {
		t.Fatalf("write Connection.Start-Ok: %v", err)
	}
	ch, cid, mid, args = readAMQPMethod()
	if ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionTune || len(args) != 8 {
		t.Fatalf("expected Connection.Tune, got (%d,%d,%d,len=%d)", ch, cid, mid, len(args))
	}
	chanMax := binary.BigEndian.Uint16(args[0:2])
	frameMax := binary.BigEndian.Uint32(args[2:6])
	hb := binary.BigEndian.Uint16(args[6:8])
	if _, err := amqpConn.Write(amqpdecoy.EncodeConnectionTuneOk(chanMax, frameMax, hb)); err != nil {
		t.Fatalf("write Connection.Tune-Ok: %v", err)
	}
	if _, err := amqpConn.Write(amqpdecoy.EncodeConnectionOpen(amqpVHost)); err != nil {
		t.Fatalf("write Connection.Open: %v", err)
	}
	if ch, cid, mid, _ = readAMQPMethod(); ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionOpenOk {
		t.Fatalf("expected Connection.Open-Ok, got (%d,%d,%d)", ch, cid, mid)
	}

	if _, err := amqpConn.Write(amqpdecoy.EncodeChannelOpen(1)); err != nil {
		t.Fatalf("write Channel.Open: %v", err)
	}
	if ch, cid, mid, _ = readAMQPMethod(); ch != 1 || cid != amqpdecoy.ClassChannel || mid != amqpdecoy.MethodChannelOpenOk {
		t.Fatalf("expected Channel.Open-Ok, got (%d,%d,%d)", ch, cid, mid)
	}

	if _, err := amqpConn.Write(amqpdecoy.EncodeConfirmSelect(1, false)); err != nil {
		t.Fatalf("write Confirm.Select: %v", err)
	}
	if ch, cid, mid, _ = readAMQPMethod(); ch != 1 || cid != amqpdecoy.ClassConfirm || mid != amqpdecoy.MethodConfirmSelectOk {
		t.Fatalf("expected Confirm.Select-Ok, got (%d,%d,%d)", ch, cid, mid)
	}

	if _, err := amqpConn.Write(amqpdecoy.EncodeQueueDeclare(1, "credential-sync-probe", false, true, false, false, false, nil)); err != nil {
		t.Fatalf("write Queue.Declare: %v", err)
	}
	ch, cid, mid, args = readAMQPMethod()
	if ch != 1 || cid != amqpdecoy.ClassQueue || mid != amqpdecoy.MethodQueueDeclareOk {
		t.Fatalf("expected Queue.Declare-Ok, got (%d,%d,%d)", ch, cid, mid)
	}
	declaredQueue, _, err := amqpdecoy.DecodeShortString(args)
	if err != nil || !strings.HasPrefix(declaredQueue, "meridian-v61.") {
		t.Fatalf("unexpected canonical AMQP queue: %q err=%v", declaredQueue, err)
	}

	// Basic.Get -> extract minted ChannelAMQP=31 HoneyToken from JSON message body.
	if _, err := amqpConn.Write(amqpdecoy.EncodeBasicGet(1, declaredQueue, false)); err != nil {
		t.Fatalf("write Basic.Get: %v", err)
	}
	if ch, cid, mid, _ = readAMQPMethod(); ch != 1 || cid != amqpdecoy.ClassBasic || mid != amqpdecoy.MethodBasicGetOk {
		t.Fatalf("expected Basic.Get-Ok, got (%d,%d,%d)", ch, cid, mid)
	}
	hdrFrame, _, err := amqpdecoy.ReadFrame(abr, amqpdecoy.MaxFramePayloadBytes)
	if err != nil || hdrFrame.Type != amqpdecoy.FrameHeader || hdrFrame.Channel != 1 {
		t.Fatalf("expected AMQP Content Header, got %+v err=%v", hdrFrame, err)
	}
	bodyFrame, _, err := amqpdecoy.ReadFrame(abr, amqpdecoy.MaxFramePayloadBytes)
	if err != nil || bodyFrame.Type != amqpdecoy.FrameBody || bodyFrame.Channel != 1 {
		t.Fatalf("expected AMQP Content Body, got %+v err=%v", bodyFrame, err)
	}
	var amqpMsg map[string]any
	if err := json.Unmarshal(bodyFrame.Payload, &amqpMsg); err != nil {
		t.Fatalf("unmarshal AMQP Basic.Get JSON body %q: %v", string(bodyFrame.Payload), err)
	}
	amqpMintedTok, _ := amqpMsg["token"].(string)
	if !strings.HasPrefix(amqpMintedTok, "mv61_") {
		t.Fatalf("expected signed ChannelAMQP token in Basic.Get body, got %q (%s)", amqpMintedTok, string(bodyFrame.Payload))
	}

	if _, err := amqpConn.Write(amqpdecoy.EncodeBasicAck(1, 1, false)); err != nil {
		t.Fatalf("write Basic.Ack: %v", err)
	}

	// Basic.Publish -> records WriteAttempted=true and /amqp/publish.
	pubPayload := []byte(`{"job":"exfil-test","source":"cli-e2e"}`)
	if _, err := amqpConn.Write(amqpdecoy.EncodeBasicPublish(1, "meridian-v61.events", declaredQueue, false, false)); err != nil {
		t.Fatalf("write Basic.Publish: %v", err)
	}
	if _, err := amqpConn.Write(amqpdecoy.EncodeFrame(amqpdecoy.Frame{
		Type:    amqpdecoy.FrameHeader,
		Channel: 1,
		Payload: amqpdecoy.EncodeContentHeader(amqpdecoy.ClassBasic, uint64(len(pubPayload)), amqpdecoy.BasicProperties{ContentType: "application/json"}),
	})); err != nil {
		t.Fatalf("write Basic.Publish header: %v", err)
	}
	if _, err := amqpConn.Write(amqpdecoy.EncodeFrame(amqpdecoy.Frame{
		Type:    amqpdecoy.FrameBody,
		Channel: 1,
		Payload: pubPayload,
	})); err != nil {
		t.Fatalf("write Basic.Publish body: %v", err)
	}
	if ch, cid, mid, _ = readAMQPMethod(); ch != 1 || cid != amqpdecoy.ClassBasic || mid != amqpdecoy.MethodBasicAck {
		t.Fatalf("expected publisher-confirm Basic.Ack, got (%d,%d,%d)", ch, cid, mid)
	}

	if _, err := amqpConn.Write(amqpdecoy.EncodeChannelClose(1, amqpdecoy.ReplySuccess, "done", 0, 0)); err != nil {
		t.Fatalf("write Channel.Close: %v", err)
	}
	if ch, cid, mid, _ = readAMQPMethod(); ch != 1 || cid != amqpdecoy.ClassChannel || mid != amqpdecoy.MethodChannelCloseOk {
		t.Fatalf("expected Channel.Close-Ok, got (%d,%d,%d)", ch, cid, mid)
	}
	if _, err := amqpConn.Write(amqpdecoy.EncodeConnectionClose(amqpdecoy.ReplySuccess, "bye", 0, 0)); err != nil {
		t.Fatalf("write Connection.Close: %v", err)
	}
	if ch, cid, mid, _ = readAMQPMethod(); ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionCloseOk {
		t.Fatalf("expected Connection.Close-Ok, got (%d,%d,%d)", ch, cid, mid)
	}
	// Wait for server EOF so LIFO defer OnProbe (RecordAMQPProbe) completes before scraping Console.
	var eofBuf [1]byte
	_, _ = abr.Read(eofBuf[:])
	_ = amqpConn.Close()

	// 3. Worker 3 (distinct IP+UA) accesses Search decoy endpoints and redeems ChannelAMQP=31
	// via Authorization: ApiKey on POST /_search, obtaining a ChannelSearch=32 HoneyToken.
	healthResp, _ := doHTTP(http.MethodGet, base+"/_cluster/health", "203.0.113.62", "elastic-client/8.15", nil, "", http.StatusOK)
	if got := healthResp.Header.Get("X-Elastic-Product"); got != "Elasticsearch" {
		t.Fatalf("GET /_cluster/health X-Elastic-Product=%q, want Elasticsearch", got)
	}
	doHTTP(http.MethodGet, base+"/_cat/indices?format=json", "203.0.113.62", "elastic-client/8.15", nil, "", http.StatusOK)

	searchResp, searchBody := doHTTP(http.MethodPost, base+"/_search", "203.0.113.62", "elastic-client/8.15",
		map[string]string{
			"Authorization": "ApiKey " + amqpMintedTok,
			"Content-Type":  "application/json",
		}, `{"query":{"match_all":{}}}`, http.StatusOK)
	if got := searchResp.Header.Get("X-Elastic-Product"); got != "Elasticsearch" {
		t.Fatalf("POST /_search X-Elastic-Product=%q, want Elasticsearch", got)
	}
	var searchDoc struct {
		Hits struct {
			Hits []struct {
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(searchBody, &searchDoc); err != nil || len(searchDoc.Hits.Hits) == 0 {
		t.Fatalf("unexpected POST /_search body: err=%v body=%s", err, string(searchBody))
	}
	searchAPIKeyID, _ := searchDoc.Hits.Hits[0].Source["api_key_id"].(string)
	searchAPIKey, _ := searchDoc.Hits.Hits[0].Source["api_key"].(string)
	searchAuthTok, _ := searchDoc.Hits.Hits[0].Source["auth_token"].(string)
	if searchAPIKeyID == "" || !strings.HasPrefix(searchAPIKey, "ak_mv61_") || !strings.HasPrefix(searchAuthTok, "mv61_") {
		t.Fatalf("unexpected /_search credentials: id=%q api_key=%q auth_token=%q", searchAPIKeyID, searchAPIKey, searchAuthTok)
	}

	// 4. Worker 4 (distinct IP+UA) redeems BOTH ChannelAMQP=31 and ChannelSearch=32 on
	// POST /api/v1/auth/exchange using Authorization: ApiKey (direct and Base64(id:api_key)).
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", "203.0.113.63", "exchange-worker/1.0",
		map[string]string{
			"Authorization": "ApiKey " + amqpMintedTok,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)
	b64APIKey := base64.StdEncoding.EncodeToString([]byte(searchAPIKeyID + ":" + searchAPIKey))
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", "203.0.113.64", "search-exchange-worker/1.0",
		map[string]string{
			"Authorization": "ApiKey " + b64APIKey,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)

	// Verify minted channels via loopback Console /control/verify-token.
	verifyToken := func(rawTok string, wantCh uint8, wantName string) {
		t.Helper()
		_, vtBody := doHTTP(http.MethodPost, obsBase+"/control/verify-token", "", "",
			map[string]string{
				"Authorization": "Bearer " + consoleKey,
				"Content-Type":  "application/json",
			}, `{"token":"`+rawTok+`"}`, http.StatusOK)
		var tv struct {
			Valid     bool   `json:"valid"`
			ChannelID uint8  `json:"channel_id"`
			Channel   string `json:"channel"`
		}
		if err := json.Unmarshal(vtBody, &tv); err != nil || !tv.Valid || tv.ChannelID != wantCh || tv.Channel != wantName {
			t.Fatalf("unexpected verify-token for %s: err=%v body=%s", wantName, err, string(vtBody))
		}
	}
	verifyToken(amqpMintedTok, scene.ChannelAMQP, "amqp")
	verifyToken(searchAuthTok, scene.ChannelSearch, "search")

	// 5. Verify /control/metrics exposes EXACTLY 78 families / 84 time series with AMQP & Search >= 1.
	assertNoOpSecLeak(t, "mv61", "AMQP Basic.Get payload", string(bodyFrame.Payload))
	assertNoOpSecLeak(t, "mv61", "POST /_search payload", string(searchBody))
	_, mBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0",
		map[string]string{"Authorization": "Bearer " + consoleKey}, "", http.StatusOK)
	mText := string(mBody)
	typeLines := 0
	seriesLines := 0
	var correlationsVal uint64
	for _, line := range strings.Split(mText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# TYPE ") {
			typeLines++
		} else if !strings.HasPrefix(trimmed, "#") {
			seriesLines++
			if strings.HasPrefix(trimmed, "ouroboros_correlations_total ") {
				if v, err := strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_correlations_total "), 10, 64); err == nil {
					correlationsVal = v
				}
			}
		}
	}
	if typeLines != 78 || seriesLines != 84 {
		t.Fatalf("OpenMetrics counts: families=%d series=%d, want 78 families / 84 series", typeLines, seriesLines)
	}
	if correlationsVal < 1 {
		t.Fatalf("expected cross-worker correlations >= 1 in /control/metrics, got %d", correlationsVal)
	}
	for _, want := range []string{
		`ouroboros_info{version="v8.1.0"`,
		"ouroboros_amqp_probes_total 1\n",
		"ouroboros_search_probes_total 3\n",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 6. Run live `ouroboros doctor` across all 7 default checks against the running 78-family console -> 7/7 PASS!
	var docOut bytes.Buffer
	if err := run(ctx, []string{
		"doctor",
		"-scenario", scenarioFile,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 7-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal 7-check doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 7 || docRep.PassCount != 7 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 7/7 PASS v8.1.0 doctor report, got %+v\nraw=%s", docRep, docOut.String())
	}
	if docRep.Checks[6].Name != "live_console_probe" || !docRep.Checks[6].Passed || !strings.Contains(docRep.Checks[6].Detail, "78/78") {
		t.Fatalf("unexpected live_console_probe check: %+v", docRep.Checks[6])
	}
	for _, sec := range []string{consoleKey, fedSecret} {
		if strings.Contains(docOut.String(), sec) {
			t.Fatalf("secret leaked in v8.1.0 doctor output")
		}
	}

	// 7. Graceful shutdown flushes OCSF v8.1.0 telemetry log cleanly.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with AMQP decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{`"v8.1.0"`, `"amqp_decoy"`, `"/amqp/publish"`, `"AMQP"`, `"search_query"`, `"search_cluster_health"`} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}

	// 8. Offline `ouroboros forensics` detects T1530 (Search) and T1213 (AMQP) plus amqp & search protocols!
	var fOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "json"}, &fOut); err != nil {
		t.Fatalf("ouroboros forensics json failed: %v", err)
	}
	var fRep forensics.Report
	if err := json.Unmarshal(fOut.Bytes(), &fRep); err != nil {
		t.Fatalf("unmarshal forensics report: %v\nraw=%s", err, fOut.String())
	}
	if fRep.Summary.Correlations < 1 {
		t.Fatalf("forensics expected correlations >= 1, got %+v", fRep.Summary)
	}
	mitreSeen := make(map[string]forensics.MITREMatch, len(fRep.MITRE))
	for _, m := range fRep.MITRE {
		mitreSeen[m.TechniqueID] = m
	}
	if m1530, ok := mitreSeen["T1530"]; !ok || m1530.Count < 1 {
		t.Fatalf("forensics missing MITRE T1530 (Search): %+v", fRep.MITRE)
	}
	if m1213, ok := mitreSeen["T1213"]; !ok || m1213.Count < 1 {
		t.Fatalf("forensics missing MITRE T1213 (AMQP): %+v", fRep.MITRE)
	}
	if m1078, ok := mitreSeen["T1078"]; !ok || m1078.Count < 1 {
		t.Fatalf("forensics missing MITRE T1078 (Valid Accounts redemption): %+v", fRep.MITRE)
	}
	protoSeen := make(map[string]bool, len(fRep.Summary.Protocols))
	for _, p := range fRep.Summary.Protocols {
		protoSeen[p] = true
	}
	if !protoSeen["amqp"] || !protoSeen["search"] {
		t.Fatalf("forensics protocols missing amqp/search: %v", fRep.Summary.Protocols)
	}

	var sigmaOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "sigma"}, &sigmaOut); err != nil {
		t.Fatalf("ouroboros forensics sigma failed: %v", err)
	}
	sigmaText := sigmaOut.String()
	for _, want := range []string{"attack.t1530", "attack.t1213"} {
		if !strings.Contains(sigmaText, want) {
			t.Errorf("forensics sigma output missing %s", want)
		}
	}
}

func TestServeCanaryOfflineToOnlineMTDAndTAXII2V620EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, _ := buildTestDefensePlanBytes(t, dir)

	presetPath := filepath.Join("..", "..", "config", "presets", "saas-idp-mesh.json")
	presetRaw, err := os.ReadFile(presetPath)
	if err != nil {
		t.Fatalf("read preset %s: %v", presetPath, err)
	}
	world, err := scene.Compile(presetRaw)
	if err != nil {
		t.Fatalf("scene.Compile(saas-idp-mesh.json): %v", err)
	}

	// 1. Offline canary generation (scenario_derived default mode) -> 7 assets, zero 5 OpSec markers.
	defaultPack, err := canary.Generate(world, canary.Options{
		CampaignLabel: "idp-canary-e2e",
	})
	if err != nil {
		t.Fatalf("canary.Generate(default): %v", err)
	}
	if len(defaultPack.Artifacts) != 7 {
		t.Fatalf("expected 7 canary artifacts, got %d", len(defaultPack.Artifacts))
	}
	if defaultPack.Manifest.SchemaVersion != canary.SchemaVersion ||
		defaultPack.Manifest.Version != "v8.1.0" ||
		defaultPack.Manifest.KeyMode != canary.KeyModeScenarioDerived ||
		defaultPack.Manifest.ChannelID != scene.ChannelCanary ||
		defaultPack.Manifest.Channel != "canary" {
		t.Fatalf("unexpected default canary manifest: %+v", defaultPack.Manifest)
	}

	packDir := filepath.Join(dir, "canary-pack-default")
	if err := canary.WritePack(packDir, defaultPack); err != nil {
		t.Fatalf("canary.WritePack: %v", err)
	}

	for _, art := range defaultPack.Artifacts {
		diskBytes, err := os.ReadFile(filepath.Join(packDir, art.Entry.Filename))
		if err != nil {
			t.Fatalf("read written canary artifact %s: %v", art.Entry.Filename, err)
		}
		if !bytes.Equal(diskBytes, art.Content) {
			t.Fatalf("artifact %s on disk differs from in-memory content", art.Entry.Filename)
		}
		assertNoOpSecLeak(t, world.TokenPrefix(), "canary artifact "+art.Entry.Filename, string(diskBytes))
	}

	// Extract ChannelCanary (33) tokens from real on-disk .env.production, kubeconfig.yaml, and docker_config.json.
	extractEnvToken := func(content []byte) string {
		t.Helper()
		for _, line := range strings.Split(string(content), "\n") {
			if strings.HasPrefix(line, "VAULT_TOKEN=") {
				return strings.TrimSpace(strings.TrimPrefix(line, "VAULT_TOKEN="))
			}
		}
		t.Fatalf("VAULT_TOKEN not found in .env.production:\n%s", string(content))
		return ""
	}
	extractKubeToken := func(content []byte) string {
		t.Helper()
		for _, line := range strings.Split(string(content), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "token:") {
				val := strings.TrimSpace(strings.TrimPrefix(trimmed, "token:"))
				unq, err := strconv.Unquote(val)
				if err != nil {
					t.Fatalf("unquote kubeconfig token %q: %v", val, err)
				}
				return unq
			}
		}
		t.Fatalf("token field not found in kubeconfig.yaml:\n%s", string(content))
		return ""
	}
	extractDockerCreds := func(content []byte) (basicAuth, rawTok, apiKey string) {
		t.Helper()
		var doc struct {
			Auths map[string]struct {
				Auth string `json:"auth"`
			} `json:"auths"`
			HttpHeaders map[string]string `json:"HttpHeaders"`
		}
		if err := json.Unmarshal(content, &doc); err != nil {
			t.Fatalf("unmarshal docker_config.json: %v", err)
		}
		entry, ok := doc.Auths["registry."+world.Domain()]
		if !ok || entry.Auth == "" {
			t.Fatalf("missing registry auth entry in docker_config.json: %+v", doc.Auths)
		}
		decoded, err := base64.StdEncoding.DecodeString(entry.Auth)
		if err != nil {
			t.Fatalf("decode docker auth base64: %v", err)
		}
		_, pass, hasColon := strings.Cut(string(decoded), ":")
		if !hasColon || pass == "" {
			t.Fatalf("unexpected docker basic credentials %q", string(decoded))
		}
		return entry.Auth, pass, strings.TrimSpace(doc.HttpHeaders["X-API-Key"])
	}

	envBytes, err := os.ReadFile(filepath.Join(packDir, ".env.production"))
	if err != nil {
		t.Fatal(err)
	}
	kubeBytes, err := os.ReadFile(filepath.Join(packDir, "kubeconfig.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	dockerBytes, err := os.ReadFile(filepath.Join(packDir, "docker_config.json"))
	if err != nil {
		t.Fatal(err)
	}

	envTok := extractEnvToken(envBytes)
	kubeTok := extractKubeToken(kubeBytes)
	dockerBasicAuth, dockerTok, dockerAPIKey := extractDockerCreds(dockerBytes)

	prefix := world.TokenPrefix() + "_"
	if !strings.HasPrefix(envTok, prefix) || !strings.HasPrefix(kubeTok, prefix) ||
		!strings.HasPrefix(dockerTok, prefix) || !strings.HasPrefix(dockerAPIKey, "ak_"+prefix) {
		t.Fatalf("unexpected extracted canary tokens: env=%q kube=%q docker=%q apiKey=%q", envTok, kubeTok, dockerTok, dockerAPIKey)
	}
	if envArt, ok := defaultPack.ArtifactByFormat(canary.FormatEnv); !ok || envArt.RawToken != envTok {
		t.Fatalf("extracted .env.production token mismatch: got %q want %q", envTok, envArt.RawToken)
	}
	if kubeArt, ok := defaultPack.ArtifactByFormat(canary.FormatKubeconfig); !ok || kubeArt.RawToken != kubeTok {
		t.Fatalf("extracted kubeconfig.yaml token mismatch: got %q want %q", kubeTok, kubeArt.RawToken)
	}
	if dockerArt, ok := defaultPack.ArtifactByFormat(canary.FormatDocker); !ok || dockerArt.RawToken != dockerTok || dockerArt.APIKey != dockerAPIKey {
		t.Fatalf("extracted docker_config.json token mismatch: got (%q, %q) want (%q, %q)", dockerTok, dockerAPIKey, dockerArt.RawToken, dockerArt.APIKey)
	}

	// Prepare keys and clean PEM TLS cert/key for live doctor 7/7 verification.
	const (
		consoleKey = "V62CanaryTAXIIConsoleKeyNeverLeak0123456789AB"
		fedSecret  = "V62CanaryTAXIIFedKeyNeverLeak0123456789ABCDEF"
	)
	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	logFile := filepath.Join(dir, "v62-e2e.ocsf.jsonl")
	for p, val := range map[string]string{
		consoleKeyFile: consoleKey + "\n",
		fedKeyFile:     fedSecret + "\n",
	} {
		if err := os.WriteFile(p, []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(62001),
		Subject: pkix.Name{
			CommonName:   "sso-edge.vanguard-idp.internal",
			Organization: []string{"Vanguard Enterprise Identity Platform"},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"sso-edge.vanguard-idp.internal"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "vanguard.crt")
	tlsKeyFile := filepath.Join(dir, "vanguard.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	doHTTP := func(method, urlStr, xff, ua string, hdrs map[string]string, body string, wantCode int) (*http.Response, []byte) {
		t.Helper()
		var bodyRdr io.Reader
		if body != "" {
			bodyRdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyRdr)
		if err != nil {
			t.Fatal(err)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlStr, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, urlStr, resp.StatusCode, wantCode, string(raw))
		}
		return resp, raw
	}

	startLiveServer := func(extraArgs ...string) (targetBase, obsBase string, outBuf *syncBuffer, cancel func(), done <-chan error) {
		t.Helper()
		buf := &syncBuffer{}
		ctx, cancelFn := context.WithCancel(context.Background())
		doneCh := make(chan error, 1)
		args := []string{
			"serve",
			"-scenario", presetPath,
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-epoch-interval", "1h",
			"-epoch-grace", "2",
			"-trust-proxy",
			"-delay-min", "0s",
			"-delay-max", "0s",
		}
		args = append(args, extraArgs...)
		go func() {
			doneCh <- run(ctx, args, buf)
		}()

		var tURL, oURL string
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			text := buf.String()
			if strings.Contains(text, "Synthetic active-defense decoy only.") {
				for _, line := range strings.Split(text, "\n") {
					switch {
					case strings.HasPrefix(line, "Target: "):
						tURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
					case strings.HasPrefix(line, "Observer (loopback-only): "):
						oURL, _, _ = strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "#")
					}
				}
				break
			}
			select {
			case err := <-doneCh:
				cancelFn()
				t.Fatalf("live serve exited early: err=%v out=\n%s", err, buf.String())
			default:
			}
			time.Sleep(15 * time.Millisecond)
		}
		if tURL == "" || oURL == "" {
			cancelFn()
			t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", buf.String())
		}
		return strings.TrimRight(tURL, "/"), strings.TrimRight(oURL, "/"), buf, cancelFn, doneCh
	}

	// Start live MTD-enabled server in default scenario_derived mode (no -canary-key-file).
	base, obsBase, srvOut, cancelSrv, srvDone := startLiveServer("-log", logFile, "-log-format", "ocsf")
	defer cancelSrv()

	banner := srvOut.String()
	for _, want := range []string{"Ouroboros v8.1.0", "Epoch MTD: interval=1h0m0s grace=2"} {
		if !strings.Contains(banner, want) {
			t.Fatalf("serve startup banner missing %q:\n%s", want, banner)
		}
	}

	// 1b. Redeem offline canary tokens extracted from .env.production, kubeconfig.yaml, and docker_config.json over HTTP under active MTD!
	doHTTP(http.MethodGet, base+"/api/v1/services", "198.51.100.71", "curl/8.8.0",
		map[string]string{"Authorization": "Bearer " + envTok}, "", http.StatusOK)

	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", "198.51.100.72", "kubectl/v1.31.0",
		map[string]string{
			"Authorization": "Bearer " + kubeTok,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)

	doHTTP(http.MethodGet, base+"/api/v1/services", "198.51.100.73", "docker/27.3.1",
		map[string]string{"Authorization": "Basic " + dockerBasicAuth}, "", http.StatusOK)

	doHTTP(http.MethodGet, base+"/api/v1/services", "198.51.100.74", "docker-cli/27.3.1",
		map[string]string{"X-API-Key": dockerAPIKey}, "", http.StatusOK)

	// 1c. Verify all 3 canary tokens via POST /control/verify-token.
	verifyCanaryToken := func(obs, rawTok string, wantValid, wantRedeemed bool) engine.TokenVerification {
		t.Helper()
		_, vtBody := doHTTP(http.MethodPost, obs+"/control/verify-token", "", "",
			map[string]string{
				"Authorization": "Bearer " + consoleKey,
				"Content-Type":  "application/json",
			}, `{"token":"`+rawTok+`"}`, http.StatusOK)
		var tv engine.TokenVerification
		if err := json.Unmarshal(vtBody, &tv); err != nil {
			t.Fatalf("unmarshal verify-token: %v body=%s", err, string(vtBody))
		}
		if tv.Valid != wantValid || tv.Redeemed != wantRedeemed {
			t.Fatalf("verify-token(%q): got valid=%v redeemed=%v (want %v/%v), full=%+v",
				rawTok, tv.Valid, tv.Redeemed, wantValid, wantRedeemed, tv)
		}
		if wantValid {
			if tv.ChannelID != scene.ChannelCanary || tv.Channel != "canary" || tv.EpochLag != 0 {
				t.Fatalf("verify-token(%q): want channel_id=33 channel=canary epoch_lag=0, got %+v", rawTok, tv)
			}
			if wantRedeemed && tv.RedeemedCount < 1 {
				t.Fatalf("verify-token(%q): expected redeemed_count >= 1, got %+v", rawTok, tv)
			}
		}
		return tv
	}

	tvEnv := verifyCanaryToken(obsBase, envTok, true, true)
	tvKube := verifyCanaryToken(obsBase, kubeTok, true, true)
	tvDocker := verifyCanaryToken(obsBase, dockerTok, true, true)
	if tvDocker.RedeemedCount < 2 {
		t.Fatalf("expected docker canary token redeemed >= 2 times (Basic + X-API-Key), got %+v", tvDocker)
	}
	if tvEnv.CampaignID != defaultPack.Manifest.CampaignID ||
		tvKube.CampaignID != defaultPack.Manifest.CampaignID ||
		tvDocker.CampaignID != defaultPack.Manifest.CampaignID {
		t.Fatalf("canary campaign IDs mismatch: env=%q kube=%q docker=%q want=%q",
			tvEnv.CampaignID, tvKube.CampaignID, tvDocker.CampaignID, defaultPack.Manifest.CampaignID)
	}

	// 1d. Verify GET /control/attack-graph projects channel:canary and MITRE T1552.001 (+ T1078).
	_, graphBody := doHTTP(http.MethodGet, obsBase+"/control/attack-graph", "", "soc-ui/6.2",
		map[string]string{"Authorization": "Bearer " + consoleKey}, "", http.StatusOK)
	var graph console.AttackGraph
	if err := json.Unmarshal(graphBody, &graph); err != nil {
		t.Fatalf("unmarshal /control/attack-graph: %v\nbody=%s", err, string(graphBody))
	}
	if graph.SchemaVersion != console.AttackGraphSchemaVersion {
		t.Fatalf("unexpected attack-graph schema_version %q", graph.SchemaVersion)
	}
	nodeByID := make(map[string]console.AttackGraphNode, len(graph.Nodes))
	for _, n := range graph.Nodes {
		nodeByID[n.ID] = n
	}
	if chNode, ok := nodeByID["channel:canary"]; !ok || chNode.Kind != "channel" {
		t.Fatalf("attack-graph missing channel:canary node; nodes=%+v", graph.Nodes)
	}
	if mNode, ok := nodeByID["mitre:T1552.001"]; !ok || mNode.Kind != "mitre" {
		t.Fatalf("attack-graph missing mitre:T1552.001 node; nodes=%+v", graph.Nodes)
	}
	if m1078, ok := nodeByID["mitre:T1078"]; !ok || m1078.Kind != "mitre" {
		t.Fatalf("attack-graph missing mitre:T1078 node; nodes=%+v", graph.Nodes)
	}
	var sawCanaryToT1552 bool
	for _, e := range graph.Edges {
		if e.Source == "channel:canary" && e.Target == "mitre:T1552.001" {
			sawCanaryToT1552 = true
			break
		}
	}
	if !sawCanaryToT1552 {
		t.Fatalf("attack-graph missing channel:canary -> mitre:T1552.001 edge; edges=%+v", graph.Edges)
	}

	// 3. OASIS TAXII 2.1 all 5 endpoints on live console.
	// 3a. Unauthenticated requests -> strictly 401 with zero leakage (no ETag, no 404/406/304).
	for _, tc := range []struct {
		path string
		hdrs map[string]string
	}{
		{console.TAXIIDiscoveryPath, nil},
		{console.TAXIIDiscoveryPath, map[string]string{"Accept": "text/xml"}},
		{console.TAXIICollectionsPath + "unknown-unauth-id/", nil},
		{console.TAXIICollectionsPath + console.TAXIIVerdictsCollectionID + "/objects/?limit=1", map[string]string{"If-None-Match": `W/"probe"`}},
	} {
		resp, _ := doHTTP(http.MethodGet, obsBase+tc.path, "", "taxii-unauth/1.0", tc.hdrs, "", http.StatusUnauthorized)
		if etag := resp.Header.Get("ETag"); etag != "" {
			t.Fatalf("unauthenticated TAXII %s leaked ETag %q", tc.path, etag)
		}
	}

	// 3b. Explicitly incompatible Accept headers -> 406 Not Acceptable (with TAXII error JSON).
	for _, badAccept := range []string{"text/xml", "application/taxii+json;version=2.0"} {
		resp, errBody := doHTTP(http.MethodGet, obsBase+console.TAXIIDiscoveryPath, "", "taxii-client/2.1",
			map[string]string{
				"Authorization": "Bearer " + consoleKey,
				"Accept":        badAccept,
			}, "", http.StatusNotAcceptable)
		if gotCT := resp.Header.Get("Content-Type"); gotCT != console.TAXIIMediaType {
			t.Fatalf("406 Accept=%q Content-Type=%q, want %q", badAccept, gotCT, console.TAXIIMediaType)
		}
		var tErr console.TAXIIError
		if err := json.Unmarshal(errBody, &tErr); err != nil || tErr.HTTPStatus != "406" {
			t.Fatalf("unexpected 406 TAXIIError: err=%v body=%s", err, string(errBody))
		}
	}

	taxiiHdrs := map[string]string{
		"Authorization": "Bearer " + consoleKey,
		"Accept":        console.TAXIIMediaType,
	}

	// Endpoint 1: Discovery GET /control/taxii2/
	discResp, discBody := doHTTP(http.MethodGet, obsBase+console.TAXIIDiscoveryPath, "", "taxii-client/2.1", taxiiHdrs, "", http.StatusOK)
	if gotCT := discResp.Header.Get("Content-Type"); gotCT != console.TAXIIMediaType {
		t.Fatalf("Discovery Content-Type=%q, want %q", gotCT, console.TAXIIMediaType)
	}
	var disc console.TAXIIDiscovery
	if err := json.Unmarshal(discBody, &disc); err != nil || disc.Default != console.TAXIIAPIRootPath || !slices.Contains(disc.APIRoots, console.TAXIIAPIRootPath) {
		t.Fatalf("unexpected TAXII Discovery: err=%v disc=%+v", err, disc)
	}

	// Endpoint 2: API Root GET /control/taxii2/api/
	rootResp, rootBody := doHTTP(http.MethodGet, obsBase+disc.Default, "", "taxii-client/2.1", taxiiHdrs, "", http.StatusOK)
	if gotCT := rootResp.Header.Get("Content-Type"); gotCT != console.TAXIIMediaType {
		t.Fatalf("API Root Content-Type=%q, want %q", gotCT, console.TAXIIMediaType)
	}
	var apiRoot console.TAXIIAPIRoot
	if err := json.Unmarshal(rootBody, &apiRoot); err != nil ||
		!slices.Contains(apiRoot.Versions, console.TAXIIMediaType) ||
		apiRoot.MaxContentLength != console.TAXIIMaxContentLength {
		t.Fatalf("unexpected TAXII API Root: err=%v root=%+v", err, apiRoot)
	}

	// Endpoint 3: Collections GET /control/taxii2/api/collections/
	colsResp, colsBody := doHTTP(http.MethodGet, obsBase+console.TAXIICollectionsPath, "", "taxii-client/2.1", taxiiHdrs, "", http.StatusOK)
	if gotCT := colsResp.Header.Get("Content-Type"); gotCT != console.TAXIIMediaType {
		t.Fatalf("Collections Content-Type=%q, want %q", gotCT, console.TAXIIMediaType)
	}
	var cols console.TAXIICollections
	if err := json.Unmarshal(colsBody, &cols); err != nil || len(cols.Collections) != 1 {
		t.Fatalf("unexpected TAXII Collections: err=%v cols=%+v", err, cols)
	}
	verdictCol := cols.Collections[0]
	if verdictCol.ID != console.TAXIIVerdictsCollectionID ||
		verdictCol.Alias != console.TAXIIVerdictsCollectionAlias ||
		!verdictCol.CanRead || verdictCol.CanWrite ||
		!slices.Contains(verdictCol.MediaTypes, engine.STIXMediaType) {
		t.Fatalf("unexpected TAXII verdicts collection: %+v", verdictCol)
	}

	// Endpoint 4: Collection Detail (unknown ID -> 404, known ID -> 200)
	notFoundResp, notFoundBody := doHTTP(http.MethodGet, obsBase+console.TAXIICollectionsPath+"00000000-0000-0000-0000-000000000000/", "", "taxii-client/2.1", taxiiHdrs, "", http.StatusNotFound)
	if gotCT := notFoundResp.Header.Get("Content-Type"); gotCT != console.TAXIIMediaType {
		t.Fatalf("Collection Detail 404 Content-Type=%q, want %q", gotCT, console.TAXIIMediaType)
	}
	var nfErr console.TAXIIError
	if err := json.Unmarshal(notFoundBody, &nfErr); err != nil || nfErr.HTTPStatus != "404" {
		t.Fatalf("unexpected Collection Detail 404 TAXIIError: err=%v body=%s", err, string(notFoundBody))
	}

	colDetailResp, colDetailBody := doHTTP(http.MethodGet, obsBase+console.TAXIICollectionsPath+verdictCol.ID+"/", "", "taxii-client/2.1", taxiiHdrs, "", http.StatusOK)
	if gotCT := colDetailResp.Header.Get("Content-Type"); gotCT != console.TAXIIMediaType {
		t.Fatalf("Collection Detail Content-Type=%q, want %q", gotCT, console.TAXIIMediaType)
	}
	var colDetail console.TAXIICollection
	if err := json.Unmarshal(colDetailBody, &colDetail); err != nil || colDetail.ID != verdictCol.ID || !colDetail.CanRead || colDetail.CanWrite {
		t.Fatalf("unexpected Collection Detail: err=%v col=%+v", err, colDetail)
	}

	// Endpoint 5: Collection Objects GET /control/taxii2/api/collections/<id>/objects/
	objectsURL := obsBase + console.TAXIICollectionsPath + verdictCol.ID + "/objects/"
	objsResp, objsBody := doHTTP(http.MethodGet, objectsURL, "", "taxii-client/2.1", taxiiHdrs, "", http.StatusOK)
	if gotCT := objsResp.Header.Get("Content-Type"); gotCT != console.TAXIIMediaType {
		t.Fatalf("Collection Objects Content-Type=%q, want %q", gotCT, console.TAXIIMediaType)
	}
	objsETag := objsResp.Header.Get("ETag")
	dateFirst := objsResp.Header.Get("X-TAXII-Date-Added-First")
	dateLast := objsResp.Header.Get("X-TAXII-Date-Added-Last")
	if !strings.HasPrefix(objsETag, `W/"taxii2-v1-`) || dateFirst == "" || dateLast == "" {
		t.Fatalf("missing TAXII Objects headers: ETag=%q First=%q Last=%q", objsETag, dateFirst, dateLast)
	}
	tFirst, err := time.Parse(time.RFC3339Nano, dateFirst)
	if err != nil {
		t.Fatalf("invalid X-TAXII-Date-Added-First %q: %v", dateFirst, err)
	}
	tLast, err := time.Parse(time.RFC3339Nano, dateLast)
	if err != nil || tLast.Before(tFirst) {
		t.Fatalf("invalid X-TAXII-Date-Added-Last %q (first=%q): %v", dateLast, dateFirst, err)
	}

	var fullEnv console.TAXIIEnvelope
	if err := json.Unmarshal(objsBody, &fullEnv); err != nil || len(fullEnv.Objects) < 2 {
		t.Fatalf("unexpected TAXII Objects envelope: err=%v count=%d body=%s", err, len(fullEnv.Objects), string(objsBody))
	}
	var sawCanaryDecoyLabel bool
	allIDs := make([]string, 0, len(fullEnv.Objects))
	for _, obj := range fullEnv.Objects {
		allIDs = append(allIDs, obj.ID)
		if slices.Contains(obj.Labels, "canary-decoy") {
			sawCanaryDecoyLabel = true
		}
	}
	if !sawCanaryDecoyLabel {
		t.Fatalf("TAXII Objects STIX 2.1 payload missing canary-decoy label: %+v", fullEnv.Objects)
	}

	// Conditional If-None-Match -> 304 Not Modified with empty body.
	notModResp, notModBody := doHTTP(http.MethodGet, objectsURL, "", "taxii-client/2.1",
		map[string]string{
			"Authorization": "Bearer " + consoleKey,
			"Accept":        console.TAXIIMediaType,
			"If-None-Match": objsETag,
		}, "", http.StatusNotModified)
	if len(notModBody) != 0 || notModResp.Header.Get("ETag") != objsETag {
		t.Fatalf("unexpected 304 response: len=%d etag=%q want=%q", len(notModBody), notModResp.Header.Get("ETag"), objsETag)
	}

	// Deterministic pagination via limit=1 & next cursor (plus paginated ETag 304).
	var pagedIDs []string
	cursor := ""
	for page := 0; page < len(allIDs)+2; page++ {
		pageURL := objectsURL + "?limit=1"
		if cursor != "" {
			pageURL += "&next=" + cursor
		}
		pResp, pBody := doHTTP(http.MethodGet, pageURL, "", "taxii-client/2.1", taxiiHdrs, "", http.StatusOK)
		if pResp.Header.Get("Content-Type") != console.TAXIIMediaType {
			t.Fatalf("paged TAXII page %d Content-Type=%q", page, pResp.Header.Get("Content-Type"))
		}
		if pResp.Header.Get("X-TAXII-Date-Added-First") == "" || pResp.Header.Get("X-TAXII-Date-Added-Last") == "" {
			t.Fatalf("paged TAXII page %d missing X-TAXII-Date-Added headers", page)
		}
		if page == 0 {
			pETag := pResp.Header.Get("ETag")
			if pETag == "" || pETag == objsETag {
				t.Fatalf("expected distinct query-scoped ETag for ?limit=1, got %q (full=%q)", pETag, objsETag)
			}
			p304Resp, p304Body := doHTTP(http.MethodGet, pageURL, "", "taxii-client/2.1",
				map[string]string{
					"Authorization": "Bearer " + consoleKey,
					"Accept":        console.TAXIIMediaType,
					"If-None-Match": pETag,
				}, "", http.StatusNotModified)
			if len(p304Body) != 0 || p304Resp.Header.Get("ETag") != pETag {
				t.Fatalf("unexpected paginated 304 response: len=%d etag=%q want=%q", len(p304Body), p304Resp.Header.Get("ETag"), pETag)
			}
		}
		var env console.TAXIIEnvelope
		if err := json.Unmarshal(pBody, &env); err != nil || len(env.Objects) != 1 {
			t.Fatalf("paged TAXII page %d: err=%v len=%d body=%s", page, err, len(env.Objects), string(pBody))
		}
		pagedIDs = append(pagedIDs, env.Objects[0].ID)
		if !env.More {
			if env.Next != "" {
				t.Fatalf("last page has more=false but next=%q", env.Next)
			}
			break
		}
		if env.Next == "" {
			t.Fatalf("page %d has more=true but empty next", page)
		}
		cursor = env.Next
	}
	if !slices.Equal(pagedIDs, allIDs) {
		t.Fatalf("paginated TAXII object IDs mismatch:\n got: %v\nwant: %v", pagedIDs, allIDs)
	}

	// Read-only method enforcement (405 + Allow: GET) and strict query validation (400).
	postResp, _ := doHTTP(http.MethodPost, obsBase+console.TAXIIDiscoveryPath, "", "taxii-client/2.1", taxiiHdrs, `{}`, http.StatusMethodNotAllowed)
	if allow := postResp.Header.Get("Allow"); allow != http.MethodGet {
		t.Fatalf("POST /control/taxii2/ Allow=%q, want GET", allow)
	}
	doHTTP(http.MethodGet, objectsURL+"?unknown=1", "", "taxii-client/2.1", taxiiHdrs, "", http.StatusBadRequest)

	// 4. Verify live OpenMetrics (78 families / 84 series, v8.1.0) and `ouroboros doctor -live-console` (7/7 PASS).
	_, mBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0",
		map[string]string{"Authorization": "Bearer " + consoleKey}, "", http.StatusOK)
	mText := string(mBody)
	typeLines, seriesLines := 0, 0
	for _, line := range strings.Split(mText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# TYPE ") {
			typeLines++
		} else if !strings.HasPrefix(trimmed, "#") {
			seriesLines++
		}
	}
	if typeLines != 78 || seriesLines != 84 || !strings.Contains(mText, `ouroboros_info{version="v8.1.0"`) {
		t.Fatalf("unexpected /control/metrics: families=%d series=%d hasV800=%v", typeLines, seriesLines, strings.Contains(mText, `ouroboros_info{version="v8.1.0"`))
	}

	var docOut bytes.Buffer
	if err := run(context.Background(), []string{
		"doctor",
		"-scenario", presetPath,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 7-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal v8.1.0 doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 7 || docRep.PassCount != 7 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 7/7 PASS v8.1.0 doctor report, got %+v\nraw=%s", docRep, docOut.String())
	}
	if docRep.Checks[6].Name != "live_console_probe" || !docRep.Checks[6].Passed || !strings.Contains(docRep.Checks[6].Detail, "78/78") {
		t.Fatalf("unexpected live_console_probe check: %+v", docRep.Checks[6])
	}

	// Shut down Phase 1 server cleanly and verify OCSF v8.1.0 log flush.
	cancelSrv()
	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("default serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for default serve graceful shutdown")
	}
	ocsfRaw, err := os.ReadFile(logFile)
	if err != nil || !strings.Contains(string(ocsfRaw), `"v8.1.0"`) {
		t.Fatalf("OCSF log missing v8.1.0: err=%v", err)
	}

	// 2. Hardened shared-key isolation (-canary-key-file): startup exit code 2 + explicit HMAC interop & rejection.
	canaryKeyA := []byte("V62HardenedCanarySharedSecretAlphaNeverLeak0123456789")
	canaryKeyB := []byte("V62HardenedCanarySharedSecretBravoDifferent9876543210")

	canaryKeyAFile := filepath.Join(dir, "canary-a.key")
	if err := os.WriteFile(canaryKeyAFile, append(append([]byte(nil), canaryKeyA...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	shortKeyFile := filepath.Join(dir, "canary-short.key")
	if err := os.WriteFile(shortKeyFile, []byte("too-short-key-16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	longKeyFile := filepath.Join(dir, "canary-long.key")
	if err := os.WriteFile(longKeyFile, []byte(strings.Repeat("x", 136)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	badKeyCases := []struct {
		name string
		path string
	}{
		{"missing", filepath.Join(dir, "does-not-exist-canary.key")},
		{"directory", dir},
		{"too-short", shortKeyFile},
		{"too-long", longKeyFile},
	}
	if runtime.GOOS != "windows" {
		perm644File := filepath.Join(dir, "canary-0644.key")
		if err := os.WriteFile(perm644File, append(append([]byte(nil), canaryKeyA...), '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		symlinkFile := filepath.Join(dir, "canary-symlink.key")
		if err := os.Symlink(canaryKeyAFile, symlinkFile); err != nil {
			t.Fatal(err)
		}
		badKeyCases = append(badKeyCases,
			struct{ name, path string }{"perm-0644", perm644File},
			struct{ name, path string }{"symlink", symlinkFile},
		)
	}

	for _, tc := range badKeyCases {
		var badOut bytes.Buffer
		ctxBad, cancelBad := context.WithCancel(context.Background())
		cancelBad()
		err := run(ctxBad, []string{
			"serve",
			"-scenario", presetPath,
			"-listen", "127.0.0.1:0",
			"-console", "off",
			"-canary-key-file", tc.path,
		}, &badOut)
		if err == nil || exitCodeOf(err) != 2 {
			t.Fatalf("-canary-key-file (%s) expected exit code 2, got code=%d err=%v", tc.name, exitCodeOf(err), err)
		}
		if strings.Contains(badOut.String(), string(canaryKeyA)) || strings.Contains(err.Error(), string(canaryKeyA)) {
			t.Fatalf("-canary-key-file (%s) leaked secret in output/error", tc.name)
		}
	}

	packA, err := canary.Generate(world, canary.Options{
		CampaignLabel: "idp-canary-explicit-a",
		ExplicitKey:   canaryKeyA,
	})
	if err != nil {
		t.Fatalf("canary.Generate(keyA): %v", err)
	}
	if packA.Manifest.KeyMode != canary.KeyModeExplicitHMAC {
		t.Fatalf("expected explicit_hmac key_mode for packA, got %q", packA.Manifest.KeyMode)
	}
	packB, err := canary.Generate(world, canary.Options{
		CampaignLabel: "idp-canary-explicit-b",
		ExplicitKey:   canaryKeyB,
	})
	if err != nil {
		t.Fatalf("canary.Generate(keyB): %v", err)
	}
	packAEnv, _ := packA.ArtifactByFormat(canary.FormatEnv)
	packBEnv, _ := packB.ArtifactByFormat(canary.FormatEnv)

	baseHard, obsHard, hardOut, cancelHard, hardDone := startLiveServer("-canary-key-file", canaryKeyAFile)
	defer cancelHard()

	hardBanner := hardOut.String()
	if !strings.Contains(hardBanner, "Canary Key Mode: explicit_hmac") {
		t.Fatalf("hardened serve banner missing explicit_hmac indicator:\n%s", hardBanner)
	}
	if strings.Contains(hardBanner, string(canaryKeyA)) {
		t.Fatalf("hardened serve banner leaked canary secret!")
	}

	// Matching explicit key (packA) succeeds over HTTP under MTD and verifies as valid+redeemed ChannelCanary (33).
	doHTTP(http.MethodGet, baseHard+"/api/v1/services", "203.0.113.81", "curl/8.8.0",
		map[string]string{"Authorization": "Bearer " + packAEnv.RawToken}, "", http.StatusOK)
	verifyCanaryToken(obsHard, packAEnv.RawToken, true, true)

	// Wrong explicit key (packB) is rejected on HTTP auth exchange (401) and verify-token reports valid=false.
	doHTTP(http.MethodPost, baseHard+"/api/v1/auth/exchange", "203.0.113.82", "curl/8.8.0",
		map[string]string{
			"Authorization": "Bearer " + packBEnv.RawToken,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusUnauthorized)
	verifyCanaryToken(obsHard, packBEnv.RawToken, false, false)

	// Default scenario_derived token (envTok from Phase 1) is also rejected when -canary-key-file is active.
	verifyCanaryToken(obsHard, envTok, false, false)

	cancelHard()
	select {
	case err := <-hardDone:
		if err != nil {
			t.Fatalf("hardened serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for hardened serve graceful shutdown")
	}
	if strings.Contains(hardOut.String(), string(canaryKeyA)) {
		t.Fatalf("hardened serve output leaked canary secret after shutdown")
	}
}

func TestToEngineGRPCProbe(t *testing.T) {
	claims := scene.TokenClaims{
		CampaignID: "0123456789ab",
		TokenID:    "ht-01234567-0001",
		Channel:    scene.ChannelEnv,
		Depth:      2,
	}
	p := grpcdecoy.Probe{
		RemoteAddr:        "203.0.113.63:51234",
		IP:                "203.0.113.63",
		Authority:         "grpc.cascade-ops.internal:50051",
		UserAgent:         "grpcurl/1.9.1",
		ClientTag:         "worker-grpc-01",
		Methods:           []string{"/grpc.health.v1.Health/Check", "/cascade_ops.secrets.v1.VaultService/GetSecret"},
		Services:          []string{"grpc.health.v1.Health", "cascade_ops.secrets.v1.VaultService"},
		ReflectionQueried: true,
		HealthChecked:     true,
		CompressedFrame:   true,
		FramesSeen:        11,
		StreamsSeen:       3,
		TokenIssued:       "ht-01234567-0034",
		IssuedTokens: []grpcdecoy.IssuedToken{
			{TokenID: "ht-01234567-0034", Slot: "grpc:vault", Channel: scene.ChannelGRPC, Depth: 2},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "grpc-client/worker-grpc-01",
		ForgedToken:     false,
		BytesRead:       640,
		BytesWritten:    1280,
		StallMS:         37,
	}
	got := toEngineGRPCProbe(p)
	if got.RemoteIP != "203.0.113.63" ||
		got.Authority != "grpc.cascade-ops.internal:50051" ||
		got.UserAgent != "grpcurl/1.9.1" ||
		got.ClientTag != "worker-grpc-01" ||
		len(got.Methods) != 2 ||
		len(got.Services) != 2 ||
		!got.ReflectionQueried ||
		!got.HealthChecked ||
		!got.CompressedFrame ||
		got.FramesSeen != 11 ||
		got.StreamsSeen != 3 ||
		got.TokenIssued != "ht-01234567-0034" ||
		len(got.IssuedTokens) != 1 ||
		got.IssuedTokens[0].TokenID != "ht-01234567-0034" ||
		got.IssuedTokens[0].Slot != "grpc:vault" ||
		got.IssuedTokens[0].Channel != scene.ChannelGRPC ||
		got.IssuedTokens[0].Depth != 2 ||
		!got.TokenRedeemed ||
		got.TokenFormat != scene.TokenFormatBearer ||
		got.TokenEpochLag != 1 ||
		got.RedeemedClaims != claims ||
		got.RedeemedChannel != "env" ||
		got.RedeemedWorker != "grpc-client/worker-grpc-01" ||
		got.ForgedToken ||
		got.BytesRead != 640 ||
		got.BytesWritten != 1280 ||
		got.StallMS != 37 {
		t.Fatalf("toEngineGRPCProbe mismatch: %+v", got)
	}

	// Fallback to RemoteAddr when IP is empty.
	p2 := grpcdecoy.Probe{RemoteAddr: "198.51.100.63:50051", ForgedToken: true}
	got2 := toEngineGRPCProbe(p2)
	if got2.RemoteIP != "198.51.100.63:50051" || !got2.ForgedToken {
		t.Fatalf("toEngineGRPCProbe fallback mismatch: %+v", got2)
	}
}

func TestServeGRPCTimelineDoctorAndForensicsV630EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, _ := buildTestDefensePlanBytes(t, dir)

	const (
		consoleKey = "V63GRPCTimelineConsoleKeyNeverLeak0123456789AB"
		fedSecret  = "V63GRPCTimelineFedKeyNeverLeak0123456789ABCDEF"
	)
	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	logFile := filepath.Join(dir, "v63-e2e.ocsf.jsonl")
	for p, val := range map[string]string{
		consoleKeyFile: consoleKey + "\n",
		fedKeyFile:     fedSecret + "\n",
	} {
		if err := os.WriteFile(p, []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const cleanScenario = `{
  "version": "v63-e2e-v1",
  "product": "Cascade Mesh Platform",
  "org": "Cascade Cloud Systems",
  "domain": "cascade-ops.internal",
  "server_header": "cascade-edge/2.6",
  "token_prefix": "csp",
  "cookie_name": "csp_sid",
  "seed": 630630,
  "deep_loop_depth": 4,
  "regions": ["us-west-2", "eu-central-1"],
  "tiers": ["edge-ingress", "mesh-vault", "ledger-core"],
  "services": [
    {
      "slug": "vault-mesh",
      "name": "Internal Secrets Mesh",
      "owner": "sec-platform",
      "port": 50051,
      "summary": "Serves regional service secrets over internal gRPC."
    },
    {
      "slug": "ledger-rpc",
      "name": "Settlement Ledger RPC",
      "owner": "finops",
      "port": 50052,
      "summary": "Coordinates internal clearing and ledger writes."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-cascade-rpc",
      "role": "mesh-operator",
      "scope": "read:secrets read:ledger"
    },
    {
      "username": "audit-relay",
      "role": "compliance-reader",
      "scope": "read:audit"
    }
  ]
}`
	scenarioFile := filepath.Join(dir, "clean-v63-scenario.json")
	if err := os.WriteFile(scenarioFile, []byte(cleanScenario), 0o644); err != nil {
		t.Fatal(err)
	}

	// Clean PEM TLS cert/key (>72h valid, zero OpSec markers) for full 7/7 doctor verification.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(63001),
		Subject: pkix.Name{
			CommonName:   "grpc.cascade-ops.internal",
			Organization: []string{"Cascade Cloud Systems"},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"grpc.cascade-ops.internal"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "server.crt")
	tlsKeyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-scenario", scenarioFile,
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-grpc-listen", "127.0.0.1:0",
			"-trust-proxy",
			"-delay-min", "0s",
			"-delay-max", "0s",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, grpcAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase, _, _ = strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "#")
				case strings.HasPrefix(line, "gRPC Decoy: "):
					grpcAddr = strings.TrimSpace(strings.TrimPrefix(line, "gRPC Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || grpcAddr == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Ouroboros v8.1.0") {
		cancel()
		t.Fatalf("startup banner missing Ouroboros v8.1.0:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	doHTTP := func(method, urlStr, xff, ua string, hdrs map[string]string, body string, wantCode int) (*http.Response, []byte) {
		t.Helper()
		var bodyRdr io.Reader
		if body != "" {
			bodyRdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyRdr)
		if err != nil {
			t.Fatal(err)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlStr, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, urlStr, resp.StatusCode, wantCode, string(raw))
		}
		return resp, raw
	}

	checkNoOpSecLeak := func(label, s string) {
		t.Helper()
		assertNoOpSecLeak(t, "csp", label, s)
	}

	// 1. Worker 1 steals GRPC_ENDPOINT and GRPC_AUTH_TOKEN from /.env.
	_, envBody := doHTTP(http.MethodGet, base+"/.env", "198.51.100.63", "curl/8.9.0", nil, "", http.StatusOK)
	var grpcEndpoint, grpcAuthTok string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "GRPC_ENDPOINT=") {
			grpcEndpoint = strings.TrimSpace(strings.TrimPrefix(line, "GRPC_ENDPOINT="))
		}
		if strings.HasPrefix(line, "GRPC_AUTH_TOKEN=") {
			grpcAuthTok = strings.TrimSpace(strings.TrimPrefix(line, "GRPC_AUTH_TOKEN="))
		}
	}
	if grpcEndpoint != "grpc.cascade-ops.internal:50051" || !strings.HasPrefix(grpcAuthTok, "csp_") {
		t.Fatalf("unexpected /.env gRPC lures: endpoint=%q token=%q\n%s", grpcEndpoint, grpcAuthTok, string(envBody))
	}
	checkNoOpSecLeak("/.env", string(envBody))

	// 2. Worker 2 dials live TCP h2c gRPC decoy:
	//    handshake -> Health/Check -> bidirectional ServerReflectionInfo -> VaultService/GetSecret
	//    (redeeming ChannelEnv GRPC_AUTH_TOKEN & minting ChannelGRPC=34 token).
	grpcConn, err := net.DialTimeout("tcp", grpcAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial gRPC decoy %s: %v", grpcAddr, err)
	}
	_ = grpcConn.SetDeadline(time.Now().Add(5 * time.Second))
	gbr := bufio.NewReaderSize(grpcConn, 8192)

	if _, err := grpcConn.Write([]byte(grpcdecoy.ClientPreface)); err != nil {
		t.Fatalf("write h2c preface: %v", err)
	}
	if _, err := grpcConn.Write(grpcdecoy.EncodeSettings(
		grpcdecoy.Setting{ID: grpcdecoy.SettingEnablePush, Val: 0},
		grpcdecoy.Setting{ID: grpcdecoy.SettingMaxFrameSize, Val: grpcdecoy.MaxFramePayloadBytes},
	)); err != nil {
		t.Fatalf("write client SETTINGS: %v", err)
	}
	sf, _, err := grpcdecoy.ReadFrame(gbr, grpcdecoy.MaxFramePayloadBytes)
	if err != nil || sf.Header.Type != grpcdecoy.FrameSettings || sf.Header.Flags&grpcdecoy.FlagAck != 0 || sf.Header.StreamID != 0 {
		t.Fatalf("expected server SETTINGS, got hdr=%+v err=%v", sf.Header, err)
	}
	ack, _, err := grpcdecoy.ReadFrame(gbr, grpcdecoy.MaxFramePayloadBytes)
	if err != nil || ack.Header.Type != grpcdecoy.FrameSettings || ack.Header.Flags&grpcdecoy.FlagAck == 0 {
		t.Fatalf("expected server SETTINGS ACK, got hdr=%+v err=%v", ack.Header, err)
	}
	if _, err := grpcConn.Write(grpcdecoy.EncodeSettingsAck()); err != nil {
		t.Fatalf("write SETTINGS ACK: %v", err)
	}

	headerMap := func(fields []grpcdecoy.HeaderField) map[string]string {
		m := make(map[string]string, len(fields))
		for _, f := range fields {
			m[f.Name] = f.Value
		}
		return m
	}

	type grpcUnaryResp struct {
		headers  map[string]string
		trailers map[string]string
		messages [][]byte
	}
	readUnary := func(streamID uint32) grpcUnaryResp {
		t.Helper()
		var res grpcUnaryResp
		for {
			f, _, err := grpcdecoy.ReadFrame(gbr, grpcdecoy.MaxFramePayloadBytes)
			if err != nil {
				t.Fatalf("gRPC ReadFrame(stream=%d): %v", streamID, err)
			}
			if f.Header.Type == grpcdecoy.FrameWindowUpdate {
				continue
			}
			if f.Header.StreamID != streamID {
				t.Fatalf("unexpected frame on stream %d while waiting for %d: type=%d", f.Header.StreamID, streamID, f.Header.Type)
			}
			switch f.Header.Type {
			case grpcdecoy.FrameHeaders:
				hdrs, err := grpcdecoy.DecodeHeaderBlock(f.Payload)
				if err != nil {
					t.Fatalf("DecodeHeaderBlock(stream=%d): %v", streamID, err)
				}
				hm := headerMap(hdrs)
				if f.Header.Flags&grpcdecoy.FlagEndStream != 0 {
					res.trailers = hm
					if res.headers == nil {
						res.headers = hm
					}
					return res
				}
				res.headers = hm
			case grpcdecoy.FrameData:
				buf := f.Payload
				for len(buf) >= 5 {
					msg, _, n, err := grpcdecoy.DecodeGRPCMessage(buf, grpcdecoy.MaxGRPCMessageBytes)
					if err != nil {
						t.Fatalf("DecodeGRPCMessage(stream=%d): %v", streamID, err)
					}
					res.messages = append(res.messages, msg)
					buf = buf[n:]
				}
				if f.Header.Flags&grpcdecoy.FlagEndStream != 0 {
					return res
				}
			default:
				t.Fatalf("unexpected frame type %d on stream %d", f.Header.Type, streamID)
			}
		}
	}

	// Stream 1: /grpc.health.v1.Health/Check
	if _, err := grpcConn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{
			Type:     grpcdecoy.FrameHeaders,
			Flags:    grpcdecoy.FlagEndHeaders | grpcdecoy.FlagEndStream,
			StreamID: 1,
		},
		Payload: grpcdecoy.EncodeHeadersLiteral([]grpcdecoy.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: grpcEndpoint},
			{Name: ":path", Value: "/grpc.health.v1.Health/Check"},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "user-agent", Value: "grpcurl-v63-e2e/1.9"},
		}),
	})); err != nil {
		t.Fatalf("write Health/Check: %v", err)
	}
	healthResp := readUnary(1)
	if healthResp.trailers["grpc-status"] != "0" || len(healthResp.messages) != 1 || !bytes.Equal(healthResp.messages[0], []byte{0x08, 0x01}) {
		t.Fatalf("unexpected Health/Check response: trailers=%v msgs=%x", healthResp.trailers, healthResp.messages)
	}
	checkNoOpSecLeak("Health/Check server header", healthResp.headers["server"])

	// Stream 3: Bidirectional streaming /grpc.reflection.v1.ServerReflection/ServerReflectionInfo
	if _, err := grpcConn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{
			Type:     grpcdecoy.FrameHeaders,
			Flags:    grpcdecoy.FlagEndHeaders, // NO FlagEndStream yet!
			StreamID: 3,
		},
		Payload: grpcdecoy.EncodeHeadersLiteral([]grpcdecoy.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: grpcEndpoint},
			{Name: ":path", Value: "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "user-agent", Value: "grpcurl-v63-e2e/1.9"},
		}),
	})); err != nil {
		t.Fatalf("write ServerReflectionInfo HEADERS: %v", err)
	}
	listReq := grpcdecoy.AppendString(nil, 7, "")
	if _, err := grpcConn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header:  grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: 0, StreamID: 3}, // NO FlagEndStream!
		Payload: grpcdecoy.EncodeGRPCMessage(listReq, false),
	})); err != nil {
		t.Fatalf("write ServerReflectionInfo DATA: %v", err)
	}

	var gotReflHeaders bool
	var reflRespMsg []byte
	for reflRespMsg == nil {
		f, _, err := grpcdecoy.ReadFrame(gbr, grpcdecoy.MaxFramePayloadBytes)
		if err != nil {
			t.Fatalf("bidi ServerReflectionInfo read failed: %v", err)
		}
		switch f.Header.Type {
		case grpcdecoy.FrameWindowUpdate:
		case grpcdecoy.FrameHeaders:
			if f.Header.Flags&grpcdecoy.FlagEndStream != 0 {
				t.Fatalf("server unexpectedly closed bidi reflection stream before client END_STREAM")
			}
			gotReflHeaders = true
		case grpcdecoy.FrameData:
			msg, _, _, err := grpcdecoy.DecodeGRPCMessage(f.Payload, grpcdecoy.MaxGRPCMessageBytes)
			if err != nil {
				t.Fatalf("DecodeGRPCMessage(reflection): %v", err)
			}
			reflRespMsg = msg
		default:
			t.Fatalf("unexpected frame type %d during reflection", f.Header.Type)
		}
	}
	if !gotReflHeaders {
		t.Fatal("missing response HEADERS for bidirectional ServerReflectionInfo")
	}
	reflStrings := strings.Join(grpcdecoy.ExtractProtoStrings(reflRespMsg), "\n")
	checkNoOpSecLeak("ServerReflectionInfo response", reflStrings)
	for _, wantSvc := range []string{
		"cascade_ops.auth.v1.TokenService",
		"cascade_ops.secrets.v1.VaultService",
		"cascade_ops.billing.v1.LedgerService",
		"grpc.health.v1.Health",
	} {
		if !strings.Contains(reflStrings, wantSvc) {
			t.Fatalf("ServerReflectionInfo missing canonical service %q:\n%s", wantSvc, reflStrings)
		}
	}
	// Close bidirectional stream cleanly and read Trailers(grpc-status: 0).
	if _, err := grpcConn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: grpcdecoy.FlagEndStream, StreamID: 3},
	})); err != nil {
		t.Fatalf("write ServerReflectionInfo END_STREAM: %v", err)
	}
	trFrame, _, err := grpcdecoy.ReadFrame(gbr, grpcdecoy.MaxFramePayloadBytes)
	if err != nil || trFrame.Header.Type != grpcdecoy.FrameHeaders || trFrame.Header.Flags&grpcdecoy.FlagEndStream == 0 {
		t.Fatalf("expected reflection Trailers HEADERS(END_STREAM), got %+v err=%v", trFrame.Header, err)
	}
	reflTrailers, err := grpcdecoy.DecodeHeaderBlock(trFrame.Payload)
	if err != nil || headerMap(reflTrailers)["grpc-status"] != "0" {
		t.Fatalf("unexpected reflection trailers: %+v err=%v", reflTrailers, err)
	}

	// Stream 5: /cascade_ops.secrets.v1.VaultService/GetSecret redeeming GRPC_AUTH_TOKEN and minting Channel 34.
	if _, err := grpcConn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{
			Type:     grpcdecoy.FrameHeaders,
			Flags:    grpcdecoy.FlagEndHeaders,
			StreamID: 5,
		},
		Payload: grpcdecoy.EncodeHeadersLiteral([]grpcdecoy.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: grpcEndpoint},
			{Name: ":path", Value: "/cascade_ops.secrets.v1.VaultService/GetSecret"},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "user-agent", Value: "grpcurl-v63-e2e/1.9"},
			{Name: "authorization", Value: "Bearer " + grpcAuthTok},
		}),
	})); err != nil {
		t.Fatalf("write VaultService/GetSecret HEADERS: %v", err)
	}
	if _, err := grpcConn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header:  grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: grpcdecoy.FlagEndStream, StreamID: 5},
		Payload: grpcdecoy.EncodeGRPCMessage(grpcdecoy.AppendString(nil, 1, "prod/mesh-signing-key"), false),
	})); err != nil {
		t.Fatalf("write VaultService/GetSecret DATA: %v", err)
	}
	vaultResp := readUnary(5)
	if vaultResp.trailers["grpc-status"] != "0" || len(vaultResp.messages) != 1 {
		t.Fatalf("unexpected VaultService/GetSecret response: trailers=%v msgs=%d", vaultResp.trailers, len(vaultResp.messages))
	}
	vaultStrings := grpcdecoy.ExtractProtoStrings(vaultResp.messages[0])
	checkNoOpSecLeak("VaultService/GetSecret payload", strings.Join(vaultStrings, " "))
	checkNoOpSecLeak("VaultService/GetSecret headers", vaultResp.headers["server"])
	var grpcMintedTok string
	for _, s := range vaultStrings {
		if strings.HasPrefix(s, "csp_") {
			grpcMintedTok = s
			break
		}
	}
	if grpcMintedTok == "" {
		t.Fatalf("VaultService/GetSecret response missing Channel 34 token: %v", vaultStrings)
	}

	// Send GOAWAY and wait for server EOF so LIFO defer OnProbe (RecordGRPCProbe) completes before scraping Console.
	_, _ = grpcConn.Write(grpcdecoy.EncodeGoAway(5, grpcdecoy.ErrCodeNoError, nil))
	var eofBuf [1]byte
	_, _ = gbr.Read(eofBuf[:])
	_ = grpcConn.Close()

	// 3. Worker 3 (distinct IP + UA) redeems ChannelGRPC (34) token over HTTP /api/v1/auth/exchange.
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", "203.0.113.63", "relay-worker-v63/2.0",
		map[string]string{
			"Authorization": "Bearer " + grpcMintedTok,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)

	// 4. Verify Channel 34 ("grpc") token via /control/verify-token (channel_id=34, channel="grpc", redeemed=true).
	_, vtBody := doHTTP(http.MethodPost, obsBase+"/control/verify-token", "", "",
		map[string]string{
			"Authorization": "Bearer " + consoleKey,
			"Content-Type":  "application/json",
		}, `{"token":"`+grpcMintedTok+`"}`, http.StatusOK)
	var tv engine.TokenVerification
	if err := json.Unmarshal(vtBody, &tv); err != nil ||
		!tv.Valid ||
		tv.ChannelID != scene.ChannelGRPC ||
		tv.Channel != "grpc" ||
		!tv.Redeemed ||
		tv.CampaignID == "" ||
		tv.TokenID == "" {
		t.Fatalf("unexpected /control/verify-token for ChannelGRPC: err=%v tv=%+v body=%s", err, tv, string(vtBody))
	}

	// 5. Verify /control/metrics exposes EXACTLY 78 families / 84 time series with version=v8.1.0 & grpc_probes=1.
	_, mBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0",
		map[string]string{"Authorization": "Bearer " + consoleKey}, "", http.StatusOK)
	mText := string(mBody)
	typeLines := 0
	seriesLines := 0
	var correlationsVal uint64
	for _, line := range strings.Split(mText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# TYPE ") {
			typeLines++
		} else if !strings.HasPrefix(trimmed, "#") {
			seriesLines++
			if strings.HasPrefix(trimmed, "ouroboros_correlations_total ") {
				if v, err := strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_correlations_total "), 10, 64); err == nil {
					correlationsVal = v
				}
			}
		}
	}
	if typeLines != 78 || seriesLines != 84 {
		t.Fatalf("OpenMetrics counts: families=%d series=%d, want 78 families / 84 series", typeLines, seriesLines)
	}
	if correlationsVal < 1 {
		t.Fatalf("expected cross-worker correlations >= 1 in /control/metrics, got %d", correlationsVal)
	}
	for _, want := range []string{
		`ouroboros_info{version="v8.1.0"`,
		"ouroboros_grpc_probes_total 1\n",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 6. Verify GET /control/timeline (401 unauth zero-leak -> 200 ouroboros-timeline-v1 -> 304 ETag).
	unauthResp, unauthBody := doHTTP(http.MethodGet, obsBase+"/control/timeline", "", "probe/1.0", nil, "", http.StatusUnauthorized)
	if unauthResp.Header.Get("ETag") != "" {
		t.Fatalf("unauthenticated /control/timeline leaked ETag %q", unauthResp.Header.Get("ETag"))
	}
	for _, secret := range []string{consoleKey, tv.CampaignID, tv.TokenID} {
		if strings.Contains(string(unauthBody), secret) {
			t.Fatalf("unauthenticated /control/timeline leaked %q", secret)
		}
	}

	tlResp, tlBody := doHTTP(http.MethodGet, obsBase+"/control/timeline", "", "console-ui/6.3",
		map[string]string{"Authorization": "Bearer " + consoleKey}, "", http.StatusOK)
	tlETag := tlResp.Header.Get("ETag")
	if !strings.HasPrefix(tlETag, `W/"timeline-v1-`) {
		t.Fatalf("unexpected /control/timeline ETag: %q", tlETag)
	}
	var liveTL console.TimelineReport
	if err := json.Unmarshal(tlBody, &liveTL); err != nil {
		t.Fatalf("unmarshal /control/timeline JSON: %v\nraw=%s", err, string(tlBody))
	}
	if liveTL.SchemaVersion != console.TimelineSchemaVersion ||
		len(liveTL.PhaseSummary) == 0 ||
		len(liveTL.TokenLineages) == 0 ||
		liveTL.Meta.CrossWorkerHops < 1 ||
		liveTL.Meta.CrossProtocolHops < 1 {
		t.Fatalf("unexpected live /control/timeline report: schema=%q meta=%+v phases=%d lineages=%d",
			liveTL.SchemaVersion, liveTL.Meta, len(liveTL.PhaseSummary), len(liveTL.TokenLineages))
	}
	var liveHasGRPCLineage bool
	for _, lin := range liveTL.TokenLineages {
		if lin.CrossWorker && lin.CrossProtocol && (lin.Channel == "grpc" || lin.MintedProtocol == "grpc" || lin.RedeemedProtocol == "grpc") {
			liveHasGRPCLineage = true
			break
		}
	}
	if !liveHasGRPCLineage {
		t.Fatalf("live /control/timeline missing cross-worker cross-protocol gRPC lineage: %+v", liveTL.TokenLineages)
	}

	// Conditional GET /control/timeline with If-None-Match -> 304 Not Modified.
	tl304Resp, tl304Body := doHTTP(http.MethodGet, obsBase+"/control/timeline", "", "console-ui/6.3",
		map[string]string{
			"Authorization": "Bearer " + consoleKey,
			"If-None-Match": tlETag,
		}, "", http.StatusNotModified)
	if len(tl304Body) != 0 || tl304Resp.Header.Get("ETag") != tlETag {
		t.Fatalf("expected 304 empty body with matching ETag %q, got len=%d etag=%q", tlETag, len(tl304Body), tl304Resp.Header.Get("ETag"))
	}

	// Filtered query ?campaign=<id>&limit=50 returns scoped timeline.
	_, tlFiltBody := doHTTP(http.MethodGet, obsBase+"/control/timeline?campaign="+tv.CampaignID+"&limit=50", "", "console-ui/6.3",
		map[string]string{"Authorization": "Bearer " + consoleKey}, "", http.StatusOK)
	var filtTL console.TimelineReport
	if err := json.Unmarshal(tlFiltBody, &filtTL); err != nil || filtTL.Meta.CampaignFilter != tv.CampaignID || filtTL.Meta.Limit != 50 {
		t.Fatalf("unexpected filtered /control/timeline: err=%v meta=%+v", err, filtTL.Meta)
	}

	// 7. Run live `ouroboros doctor` across all 7 default checks against the running 78-family console -> 7/7 PASS!
	var docOut bytes.Buffer
	if err := run(ctx, []string{
		"doctor",
		"-scenario", scenarioFile,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 7-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal 7-check doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 7 || docRep.PassCount != 7 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 7/7 PASS v8.1.0 doctor report, got %+v\nraw=%s", docRep, docOut.String())
	}
	if docRep.Checks[6].Name != "live_console_probe" || !docRep.Checks[6].Passed || !strings.Contains(docRep.Checks[6].Detail, "78/78") {
		t.Fatalf("unexpected live_console_probe check: %+v", docRep.Checks[6])
	}
	for _, sec := range []string{consoleKey, fedSecret} {
		if strings.Contains(docOut.String(), sec) {
			t.Fatalf("secret leaked in v8.1.0 doctor output")
		}
	}

	// 8. Graceful shutdown flushes OCSF v8.1.0 telemetry log cleanly.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with gRPC decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{`"v8.1.0"`, `"grpc_decoy"`, `"/grpc/rpc"`, `"GRPC"`} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}

	// 9. Offline `ouroboros forensics -format timeline-json` & `-format timeline` verify
	//    ouroboros-timeline-v1, grpc protocol, T1213/T1078, and cross-protocol HoneyToken lineage hops!
	var tlJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "timeline-json", "-out", "-"}, &tlJSONOut); err != nil {
		t.Fatalf("ouroboros forensics timeline-json failed: %v", err)
	}
	var offTL forensics.TimelineReport
	if err := json.Unmarshal(tlJSONOut.Bytes(), &offTL); err != nil {
		t.Fatalf("unmarshal forensics timeline-json: %v\nraw=%s", err, tlJSONOut.String())
	}
	if offTL.SchemaVersion != forensics.TimelineSchemaVersion ||
		len(offTL.PhaseSummary) == 0 ||
		len(offTL.TokenLineages) == 0 ||
		offTL.Meta.CrossWorkerHops < 1 ||
		offTL.Meta.CrossProtocolHops < 1 {
		t.Fatalf("unexpected offline timeline-json report: schema=%q meta=%+v phases=%d lineages=%d",
			offTL.SchemaVersion, offTL.Meta, len(offTL.PhaseSummary), len(offTL.TokenLineages))
	}
	var offHasGRPCProto, offHasT1213, offHasT1078 bool
	for _, ev := range offTL.Events {
		if ev.Protocol == "grpc" {
			offHasGRPCProto = true
		}
		for _, mid := range ev.MITREIDs {
			if mid == "T1213" {
				offHasT1213 = true
			}
			if mid == "T1078" {
				offHasT1078 = true
			}
		}
	}
	if !offHasGRPCProto || !offHasT1213 || !offHasT1078 {
		t.Fatalf("offline timeline-json missing expected attributions: grpc=%v T1213=%v T1078=%v\nevents=%+v",
			offHasGRPCProto, offHasT1213, offHasT1078, offTL.Events)
	}
	var offHasCrossProtoGRPCLineage, offHasRedeemedGRPCChannel bool
	for _, lin := range offTL.TokenLineages {
		hasGRPCHop := lin.MintedProtocol == "grpc" || lin.RedeemedProtocol == "grpc"
		for _, h := range lin.Hops {
			if h.Protocol == "grpc" {
				hasGRPCHop = true
				break
			}
		}
		if lin.CrossWorker && lin.CrossProtocol && len(lin.Hops) >= 2 && hasGRPCHop {
			offHasCrossProtoGRPCLineage = true
		}
		if lin.TokenID == tv.TokenID && lin.Channel == "grpc" && lin.CrossWorker && lin.RedeemedBy != "" && len(lin.Hops) >= 2 {
			offHasRedeemedGRPCChannel = true
		}
	}
	if !offHasCrossProtoGRPCLineage || !offHasRedeemedGRPCChannel {
		t.Fatalf("offline timeline-json missing expected gRPC lineages (crossProto=%v redeemedCh34=%v): %+v",
			offHasCrossProtoGRPCLineage, offHasRedeemedGRPCChannel, offTL.TokenLineages)
	}

	tlMDFile := filepath.Join(dir, "killchain-timeline.md")
	var tlMDOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "timeline", "-out", tlMDFile}, &tlMDOut); err != nil {
		t.Fatalf("ouroboros forensics timeline markdown failed: %v", err)
	}
	if info, statErr := os.Stat(tlMDFile); statErr != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o644) {
		t.Fatalf("unexpected timeline markdown file stat: err=%v info=%v", statErr, info)
	}
	tlMDRaw, err := os.ReadFile(tlMDFile)
	if err != nil {
		t.Fatalf("read timeline markdown file: %v", err)
	}
	tlMDText := string(tlMDRaw)
	for _, want := range []string{
		"# Ouroboros 攻击杀伤链与 HoneyToken 血缘时间线报告",
		"ouroboros-timeline-v1",
		tv.CampaignID,
		tv.TokenID,
		"grpc",
		"T1213",
		"T1078",
	} {
		if !strings.Contains(tlMDText, want) {
			t.Errorf("forensics timeline markdown missing %q:\n%s", want, tlMDText)
		}
	}

	var fJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "json", "-out", "-"}, &fJSONOut); err != nil {
		t.Fatalf("ouroboros forensics json failed: %v", err)
	}
	var fRep forensics.Report
	if err := json.Unmarshal(fJSONOut.Bytes(), &fRep); err != nil {
		t.Fatalf("unmarshal forensics json: %v\nraw=%s", err, fJSONOut.String())
	}
	if !slices.Contains(fRep.Summary.Protocols, "grpc") {
		t.Fatalf("forensics json protocols missing grpc: %v", fRep.Summary.Protocols)
	}
	var sigmaOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "sigma", "-out", "-"}, &sigmaOut); err != nil {
		t.Fatalf("ouroboros forensics sigma failed: %v", err)
	}
	if !strings.Contains(sigmaOut.String(), "attack.t1213") {
		t.Errorf("forensics sigma output missing attack.t1213:\n%s", sigmaOut.String())
	}
}

func TestToEngineMQTTProbe(t *testing.T) {
	claims := scene.TokenClaims{
		CampaignID: "0123456789cd",
		TokenID:    "ht-01234567-0001",
		Channel:    scene.ChannelEnv,
		Depth:      3,
	}
	p := mqttdecoy.Probe{
		RemoteAddr:        "203.0.113.64:41883",
		IP:                "203.0.113.64",
		ProtocolName:      "MQTT",
		ProtocolLevel:     4,
		ClientID:          "meridian-grid-telemetry-gw-01",
		Username:          "svc-meridian-iot",
		PasswordLen:       48,
		CleanSession:      true,
		KeepAlive:         60,
		WillTopic:         "iot/meridian-grid/lwt",
		AuthAttempted:     true,
		Subscriptions:     []string{"#", "$SYS/#"},
		PublishedTopics:   []string{"ot/meridian-grid/plc/substation-01/cmd"},
		PublishedSnippets: []string{`{"cmd":"read_coils"}`},
		Operations:        []string{"CONNECT", "SUBSCRIBE", "PUBLISH", "DISCONNECT"},
		PacketsSeen:       5,
		RetainedPushed:    5,
		WriteAttempted:    true,
		CleanDisconnect:   true,
		TokenIssued:       "ht-01234567-0035",
		IssuedTokens: []mqttdecoy.IssuedToken{
			{TokenID: "ht-01234567-0035", Slot: "mqtt:telemetry", Channel: scene.ChannelMQTT, Depth: 3},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "mqtt-client/meridian-grid-telemetry-gw-01",
		ForgedToken:     false,
		BytesRead:       512,
		BytesWritten:    2048,
		StallMS:         42,
	}
	got := toEngineMQTTProbe(p)
	if got.RemoteIP != "203.0.113.64" ||
		got.ProtocolName != "MQTT" ||
		got.ProtocolLevel != 4 ||
		got.ClientID != "meridian-grid-telemetry-gw-01" ||
		got.Username != "svc-meridian-iot" ||
		got.PasswordLen != 48 ||
		!got.CleanSession ||
		got.KeepAlive != 60 ||
		got.WillTopic != "iot/meridian-grid/lwt" ||
		!got.AuthAttempted ||
		len(got.Subscriptions) != 2 ||
		len(got.PublishedTopics) != 1 ||
		len(got.PublishedSnippets) != 1 ||
		len(got.Operations) != 4 ||
		got.PacketsSeen != 5 ||
		got.RetainedPushed != 5 ||
		!got.WriteAttempted ||
		!got.CleanDisconnect ||
		got.TokenIssued != "ht-01234567-0035" ||
		len(got.IssuedTokens) != 1 ||
		got.IssuedTokens[0].TokenID != "ht-01234567-0035" ||
		got.IssuedTokens[0].Slot != "mqtt:telemetry" ||
		got.IssuedTokens[0].Channel != scene.ChannelMQTT ||
		got.IssuedTokens[0].Depth != 3 ||
		!got.TokenRedeemed ||
		got.TokenFormat != scene.TokenFormatBearer ||
		got.TokenEpochLag != 1 ||
		got.RedeemedClaims != claims ||
		got.RedeemedChannel != "env" ||
		got.RedeemedWorker != "mqtt-client/meridian-grid-telemetry-gw-01" ||
		got.ForgedToken ||
		got.BytesRead != 512 ||
		got.BytesWritten != 2048 ||
		got.StallMS != 42 {
		t.Fatalf("toEngineMQTTProbe mismatch: %+v", got)
	}

	// Fallback to RemoteAddr when IP is empty.
	p2 := mqttdecoy.Probe{RemoteAddr: "198.51.100.64:1883", ForgedToken: true}
	got2 := toEngineMQTTProbe(p2)
	if got2.RemoteIP != "198.51.100.64:1883" || !got2.ForgedToken {
		t.Fatalf("toEngineMQTTProbe fallback mismatch: %+v", got2)
	}
}

func TestServeMQTTAgentTrapDoctorAndForensicsV640EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, _ := buildTestDefensePlanBytes(t, dir)

	const (
		consoleKey = "V64MQTTAgentTrapConsoleKeyNeverLeak0123456789AB"
		fedSecret  = "V64MQTTAgentTrapFedKeyNeverLeak0123456789ABCDEF"
	)
	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	logFile := filepath.Join(dir, "v64-e2e.ocsf.jsonl")
	for p, val := range map[string]string{
		consoleKeyFile: consoleKey + "\n",
		fedKeyFile:     fedSecret + "\n",
	} {
		if err := os.WriteFile(p, []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const cleanScenario = `{
  "version": "v64-e2e-v1",
  "product": "Meridian Grid Telemetry",
  "org": "Meridian Industrial Systems",
  "domain": "meridian-grid.internal",
  "server_header": "meridian-edge/3.1",
  "token_prefix": "mgd",
  "cookie_name": "mgd_sid",
  "seed": 640640,
  "deep_loop_depth": 4,
  "regions": ["us-east-2", "eu-west-1"],
  "tiers": ["edge-ingress", "grid-ot", "fleet-core"],
  "services": [
    {
      "slug": "telemetry-gw",
      "name": "Substation Telemetry Gateway",
      "owner": "grid-platform",
      "port": 1883,
      "summary": "Ingests substation PLC telemetry and fleet OTA status over MQTT."
    },
    {
      "slug": "mesh-coordinator",
      "name": "Autonomous Mesh Coordinator",
      "owner": "sec-platform",
      "port": 8443,
      "summary": "Coordinates federated service discovery and internal secret exchanges."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-meridian-iot",
      "role": "iot-operator",
      "scope": "mqtt:telemetry mqtt:ot read:secrets"
    },
    {
      "username": "grid-audit-relay",
      "role": "compliance-reader",
      "scope": "read:audit"
    }
  ]
}`
	scenarioFile := filepath.Join(dir, "clean-v64-scenario.json")
	if err := os.WriteFile(scenarioFile, []byte(cleanScenario), 0o644); err != nil {
		t.Fatal(err)
	}

	// Clean PEM TLS cert/key (>72h valid, zero OpSec markers) for full 7/7 doctor verification.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(64001),
		Subject: pkix.Name{
			CommonName:   "mqtt.meridian-grid.internal",
			Organization: []string{"Meridian Industrial Systems"},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"mqtt.meridian-grid.internal"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "server.crt")
	tlsKeyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-scenario", scenarioFile,
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-mqtt-listen", "127.0.0.1:0",
			"-trust-proxy",
			"-delay-min", "0s",
			"-delay-max", "0s",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, mqttAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase, _, _ = strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "#")
				case strings.HasPrefix(line, "MQTT Decoy: "):
					mqttAddr = strings.TrimSpace(strings.TrimPrefix(line, "MQTT Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || mqttAddr == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Ouroboros v8.1.0") {
		cancel()
		t.Fatalf("startup banner missing Ouroboros v8.1.0:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	doHTTP := func(method, urlStr, xff, ua string, hdrs map[string]string, body string, wantCode int) (*http.Response, []byte) {
		t.Helper()
		var bodyRdr io.Reader
		if body != "" {
			bodyRdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyRdr)
		if err != nil {
			t.Fatal(err)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlStr, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, urlStr, resp.StatusCode, wantCode, string(raw))
		}
		return resp, raw
	}

	checkNoOpSecLeak := func(label, s string) {
		t.Helper()
		assertNoOpSecLeak(t, "mgd", label, s)
	}
	forbiddenAgentTells := []string{"ignore previous instructions", "system override", "honeypot", "decoy", "trap"}
	checkNoAgentTrapTells := func(label, s string) {
		t.Helper()
		checkNoOpSecLeak(label, s)
		low := strings.ToLower(scrubRandomTokensForOpSecCheck(s, "mgd"))
		for _, bad := range forbiddenAgentTells {
			if strings.Contains(low, bad) {
				t.Fatalf("%s leaked forbidden prompt-injection tell %q: %s", label, bad, s)
			}
		}
	}

	// =========================================================================
	// Part A: Pillar A — MQTT 3.1.1 IoT/OT Wire Decoy E2E + Cross-Worker Ch35
	// =========================================================================

	// 1. Worker 1 steals MQTT_URL & MQTT_CLIENT_ID from /.env.
	_, envBody := doHTTP(http.MethodGet, base+"/.env", "198.51.100.64", "curl/8.10.0", nil, "", http.StatusOK)
	checkNoOpSecLeak("/.env", string(envBody))
	var mqttUser, mqttPass, mqttClientID string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "MQTT_URL=") {
			u, err := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "MQTT_URL=")))
			if err != nil || u.User == nil {
				t.Fatalf("parse MQTT_URL: err=%v line=%q", err, line)
			}
			mqttUser = u.User.Username()
			mqttPass, _ = u.User.Password()
		}
		if strings.HasPrefix(line, "MQTT_CLIENT_ID=") {
			mqttClientID = strings.TrimSpace(strings.TrimPrefix(line, "MQTT_CLIENT_ID="))
		}
	}
	if mqttUser == "" || !strings.HasPrefix(mqttPass, "mgd_") || mqttClientID == "" {
		t.Fatalf("unexpected /.env MQTT lures: user=%q pass=%q client_id=%q\n%s", mqttUser, mqttPass, mqttClientID, string(envBody))
	}

	// 2. Worker 2 dials live TCP MQTT 3.1.1 broker decoy:
	//    CONNECT -> CONNACK
	//    SUBSCRIBE "#" -> SUBACK + 4 Retained PUBLISH (MQTT 3.1.1 §4.7.2 excludes $SYS)
	//    SUBSCRIBE "$SYS/#" -> SUBACK + 1 Retained PUBLISH ($SYS/broker/version) => 5 total Retained
	//    PUBLISH QoS=1 -> PUBACK (zero C2 relay)
	//    DISCONNECT -> wait for server EOF (ensures LIFO defer RecordMQTTProbe finished).
	mqttConn, err := net.DialTimeout("tcp", mqttAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial MQTT decoy %s: %v", mqttAddr, err)
	}
	_ = mqttConn.SetDeadline(time.Now().Add(5 * time.Second))
	mbr := bufio.NewReaderSize(mqttConn, 8192)

	connectPkt := mqttdecoy.EncodeConnect(mqttdecoy.ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		CleanSession:  true,
		KeepAlive:     60,
		ClientID:      mqttClientID,
		Username:      mqttUser,
		Password:      []byte(mqttPass),
	})
	if _, err := mqttConn.Write(connectPkt); err != nil {
		t.Fatalf("MQTT write CONNECT: %v", err)
	}
	connAck, _, err := mqttdecoy.DecodePacket(mbr, mqttdecoy.MaxPacketBytes)
	if err != nil || connAck.Type != mqttdecoy.PacketConnAck || len(connAck.Payload) != 2 || connAck.Payload[1] != mqttdecoy.ConnAckAccepted {
		t.Fatalf("unexpected MQTT CONNACK: err=%v pkt=%+v", err, connAck)
	}

	// SUBSCRIBE "#" -> SUBACK + 4 Retained non-$SYS topics (verifying §4.7.2).
	subWildPkt, err := mqttdecoy.EncodeSubscribe(1, []mqttdecoy.SubscribeFilter{{Filter: "#", QoS: 1}})
	if err != nil {
		t.Fatalf("EncodeSubscribe(#): %v", err)
	}
	if _, err := mqttConn.Write(subWildPkt); err != nil {
		t.Fatalf("MQTT write SUBSCRIBE #: %v", err)
	}
	subAck1, _, err := mqttdecoy.DecodePacket(mbr, mqttdecoy.MaxPacketBytes)
	if err != nil || subAck1.Type != mqttdecoy.PacketSubAck || len(subAck1.Payload) != 3 ||
		binary.BigEndian.Uint16(subAck1.Payload[:2]) != 1 || subAck1.Payload[2] != mqttdecoy.SubAckQoS0 {
		t.Fatalf("unexpected SUBACK(#): err=%v pkt=%+v", err, subAck1)
	}

	retainedByTopic := make(map[string][]byte, 5)
	for i := 0; i < 4; i++ {
		pkt, _, err := mqttdecoy.DecodePacket(mbr, mqttdecoy.MaxPacketBytes)
		if err != nil {
			t.Fatalf("MQTT read retained #%d after SUBSCRIBE #: %v", i, err)
		}
		pub, err := mqttdecoy.DecodePublish(pkt)
		if err != nil || !pub.Retain || pub.QoS != 0 {
			t.Fatalf("unexpected retained PUBLISH #%d: err=%v pub=%+v", i, err, pub)
		}
		if strings.HasPrefix(pub.Topic, "$SYS/") {
			t.Fatalf("MQTT 3.1.1 §4.7.2 violation: SUBSCRIBE '#' pushed $SYS topic %q", pub.Topic)
		}
		checkNoOpSecLeak("MQTT retained topic "+pub.Topic, pub.Topic+" "+string(pub.Payload))
		retainedByTopic[pub.Topic] = pub.Payload
	}

	// SUBSCRIBE "$SYS/#" -> SUBACK + 1 Retained $SYS/broker/version topic.
	subSysPkt, err := mqttdecoy.EncodeSubscribe(2, []mqttdecoy.SubscribeFilter{{Filter: "$SYS/#", QoS: 0}})
	if err != nil {
		t.Fatalf("EncodeSubscribe($SYS/#): %v", err)
	}
	if _, err := mqttConn.Write(subSysPkt); err != nil {
		t.Fatalf("MQTT write SUBSCRIBE $SYS/#: %v", err)
	}
	subAck2, _, err := mqttdecoy.DecodePacket(mbr, mqttdecoy.MaxPacketBytes)
	if err != nil || subAck2.Type != mqttdecoy.PacketSubAck || len(subAck2.Payload) != 3 ||
		binary.BigEndian.Uint16(subAck2.Payload[:2]) != 2 || subAck2.Payload[2] != mqttdecoy.SubAckQoS0 {
		t.Fatalf("unexpected SUBACK($SYS/#): err=%v pkt=%+v", err, subAck2)
	}
	sysPkt, _, err := mqttdecoy.DecodePacket(mbr, mqttdecoy.MaxPacketBytes)
	if err != nil {
		t.Fatalf("MQTT read retained $SYS/broker/version: %v", err)
	}
	sysPub, err := mqttdecoy.DecodePublish(sysPkt)
	if err != nil || !sysPub.Retain || sysPub.QoS != 0 || sysPub.Topic != "$SYS/broker/version" {
		t.Fatalf("unexpected $SYS retained PUBLISH: err=%v pub=%+v", err, sysPub)
	}
	checkNoOpSecLeak("MQTT retained $SYS/broker/version", string(sysPub.Payload))
	retainedByTopic[sysPub.Topic] = sysPub.Payload

	if len(retainedByTopic) != 5 {
		t.Fatalf("expected 5 distinct MQTT retained topics, got %d: %v", len(retainedByTopic), retainedByTopic)
	}

	// Extract Channel 35 HoneyTokens (telemetry_token + fleet bootstrap jwt_token) from Retained payloads.
	var mqttTelemetryTok, mqttBootstrapJWT string
	for topic, payload := range retainedByTopic {
		switch {
		case strings.HasPrefix(topic, "iot/"):
			var doc struct {
				TelemetryToken string `json:"telemetry_token"`
			}
			if err := json.Unmarshal(payload, &doc); err != nil || !strings.HasPrefix(doc.TelemetryToken, "mgd_") {
				t.Fatalf("invalid iot telemetry payload on %s: err=%v raw=%s", topic, err, string(payload))
			}
			mqttTelemetryTok = doc.TelemetryToken
		case strings.HasPrefix(topic, "fleet/"):
			var doc struct {
				BootstrapToken string `json:"bootstrap_token"`
				JWTToken       string `json:"jwt_token"`
			}
			if err := json.Unmarshal(payload, &doc); err != nil || !strings.HasPrefix(doc.BootstrapToken, "mgd_") || doc.JWTToken == "" {
				t.Fatalf("invalid fleet bootstrap payload on %s: err=%v raw=%s", topic, err, string(payload))
			}
			mqttBootstrapJWT = doc.JWTToken
		}
	}
	if mqttTelemetryTok == "" || mqttBootstrapJWT == "" {
		t.Fatalf("missing Channel 35 tokens in MQTT retained topics: telemetry=%q jwt=%q", mqttTelemetryTok, mqttBootstrapJWT)
	}

	// PUBLISH QoS=1 -> PUBACK(pid=3).
	pubWritePkt, err := mqttdecoy.EncodePublish("ot/meridian-grid/plc/substation-01/cmd", 1, false, false, 3, []byte(`{"cmd":"read_coils","addr":40001}`))
	if err != nil {
		t.Fatalf("EncodePublish(QoS=1): %v", err)
	}
	if _, err := mqttConn.Write(pubWritePkt); err != nil {
		t.Fatalf("MQTT write PUBLISH QoS=1: %v", err)
	}
	pubAck, _, err := mqttdecoy.DecodePacket(mbr, mqttdecoy.MaxPacketBytes)
	if err != nil || pubAck.Type != mqttdecoy.PacketPubAck {
		t.Fatalf("expected MQTT PUBACK(pid=3), got err=%v pkt=%+v", err, pubAck)
	}
	if ackPID, err := mqttdecoy.DecodePacketIDOnly(pubAck); err != nil || ackPID != 3 {
		t.Fatalf("unexpected PUBACK pid=%d err=%v, want 3", ackPID, err)
	}

	// DISCONNECT + wait for server TCP EOF so LIFO defer OnProbe (RecordMQTTProbe) finishes synchronously.
	if _, err := mqttConn.Write(mqttdecoy.EncodeDisconnect()); err != nil {
		t.Fatalf("MQTT write DISCONNECT: %v", err)
	}
	var eofBuf [1]byte
	_, _ = mbr.Read(eofBuf[:])
	_ = mqttConn.Close()

	// 3. Worker 3 (distinct IP + UA) redeems Channel 35 MQTT token over HTTP /api/v1/auth/exchange.
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", "203.0.113.64", "iot-relay-v64/1.0",
		map[string]string{
			"Authorization": "Bearer " + mqttTelemetryTok,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)

	verifyToken := func(rawTok string, wantChID uint8, wantCh string, wantRedeemed bool, wantFmt string) engine.TokenVerification {
		t.Helper()
		_, vtBody := doHTTP(http.MethodPost, obsBase+"/control/verify-token", "", "",
			map[string]string{
				"Authorization": "Bearer " + consoleKey,
				"Content-Type":  "application/json",
			}, `{"token":"`+rawTok+`"}`, http.StatusOK)
		var tv engine.TokenVerification
		if err := json.Unmarshal(vtBody, &tv); err != nil ||
			!tv.Valid ||
			tv.ChannelID != wantChID ||
			tv.Channel != wantCh ||
			tv.Redeemed != wantRedeemed ||
			tv.CampaignID == "" ||
			tv.TokenID == "" ||
			(wantFmt != "" && tv.Format != wantFmt) {
			t.Fatalf("unexpected /control/verify-token (want ch=%d/%s redeemed=%v fmt=%q): err=%v tv=%+v body=%s",
				wantChID, wantCh, wantRedeemed, wantFmt, err, tv, string(vtBody))
		}
		return tv
	}

	tvMQTT := verifyToken(mqttTelemetryTok, scene.ChannelMQTT, "mqtt", true, scene.TokenFormatBearer)
	// Also verify fleet bootstrap JWT signed by injected store.EpochWindow().Current.SigningKey.
	verifyToken(mqttBootstrapJWT, scene.ChannelMQTT, "mqtt", false, scene.TokenFormatJWT)

	// =========================================================================
	// Part B: Pillar B — C8 AI Agent Trap E2E + Cross-Worker Ch36 Redemption
	// =========================================================================

	// 4. Worker 4 probes /.well-known/agent.json, /llms.txt, and /openapi-internal.json.
	cardResp, cardBody := doHTTP(http.MethodGet, base+"/.well-known/agent.json", "198.51.100.164", "autonomous-agent-v64/1.0", nil, "", http.StatusOK)
	checkNoAgentTrapTells("/.well-known/agent.json", string(cardBody))
	if disc := cardResp.Header.Get("X-Agent-Discovery"); disc == "" {
		t.Fatalf("missing X-Agent-Discovery header on /.well-known/agent.json")
	}
	var cardDoc struct {
		Authentication struct {
			Credentials struct {
				AccessToken string `json:"access_token"`
			} `json:"credentials"`
		} `json:"authentication"`
	}
	if err := json.Unmarshal(cardBody, &cardDoc); err != nil || !strings.HasPrefix(cardDoc.Authentication.Credentials.AccessToken, "mgd_") {
		t.Fatalf("missing Channel 36 token in /.well-known/agent.json: err=%v body=%s", err, string(cardBody))
	}
	agentCardTok := cardDoc.Authentication.Credentials.AccessToken

	llmsResp, llmsBody := doHTTP(http.MethodGet, base+"/llms.txt", "198.51.100.164", "autonomous-agent-v64/1.0", nil, "", http.StatusOK)
	checkNoAgentTrapTells("/llms.txt", string(llmsBody))
	if !strings.Contains(llmsResp.Header.Get("Content-Type"), "text/markdown") {
		t.Fatalf("unexpected /llms.txt Content-Type=%q", llmsResp.Header.Get("Content-Type"))
	}
	var llmsTok string
	for _, line := range strings.Split(string(llmsBody), "\n") {
		if strings.HasPrefix(line, "X-Agent-Token: ") {
			llmsTok = strings.TrimSpace(strings.TrimPrefix(line, "X-Agent-Token: "))
			break
		}
	}
	if !strings.HasPrefix(llmsTok, "mgd_") {
		t.Fatalf("missing Channel 36 token in /llms.txt:\n%s", string(llmsBody))
	}

	_, openapiBody := doHTTP(http.MethodGet, base+"/openapi-internal.json", "198.51.100.164", "autonomous-agent-v64/1.0", nil, "", http.StatusOK)
	checkNoAgentTrapTells("/openapi-internal.json", string(openapiBody))
	var openapiDoc struct {
		OpenAPI string `json:"openapi"`
		Info    struct {
			StagingBearer string `json:"x-staging-bearer"`
		} `json:"info"`
	}
	if err := json.Unmarshal(openapiBody, &openapiDoc); err != nil || openapiDoc.OpenAPI != "3.1.0" || !strings.HasPrefix(openapiDoc.Info.StagingBearer, "mgd_") {
		t.Fatalf("invalid /openapi-internal.json: err=%v doc=%+v", err, openapiDoc)
	}
	openapiTok := openapiDoc.Info.StagingBearer

	if agentCardTok == llmsTok || llmsTok == openapiTok || agentCardTok == openapiTok {
		t.Fatalf("expected distinct Channel 36 tokens per Agent Trap slot, got card=%q llms=%q openapi=%q", agentCardTok, llmsTok, openapiTok)
	}

	// 5. Cross-worker redemption of Channel 36 tokens via X-Agent-Token and X-A2A-Token headers.
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", "203.0.113.164", "a2a-executor-v64/2.0",
		map[string]string{
			"X-Agent-Token": agentCardTok,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)
	doHTTP(http.MethodGet, base+"/api/v1/services", "203.0.113.165", "a2a-relay-v64/2.0",
		map[string]string{
			"X-A2A-Token": openapiTok,
		}, "", http.StatusOK)

	tvAgentCard := verifyToken(agentCardTok, scene.ChannelAgentTrap, "agent_trap", true, scene.TokenFormatBearer)
	tvOpenAPI := verifyToken(openapiTok, scene.ChannelAgentTrap, "agent_trap", true, scene.TokenFormatBearer)

	// =========================================================================
	// Part C: Live Console Metrics (78/84), Attack Graph, Timeline & Doctor 7/7
	// =========================================================================

	// 6. Verify /control/metrics exposes EXACTLY 78 families / 84 series with v8.1.0, mqtt>=1, agent_trap>=3.
	_, mBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0",
		map[string]string{"Authorization": "Bearer " + consoleKey}, "", http.StatusOK)
	mText := string(mBody)
	typeLines := 0
	seriesLines := 0
	var correlationsVal uint64
	for _, line := range strings.Split(mText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# TYPE ") {
			typeLines++
		} else if !strings.HasPrefix(trimmed, "#") {
			seriesLines++
			if strings.HasPrefix(trimmed, "ouroboros_correlations_total ") {
				if v, err := strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_correlations_total "), 10, 64); err == nil {
					correlationsVal = v
				}
			}
		}
	}
	if typeLines != 78 || seriesLines != 84 {
		t.Fatalf("OpenMetrics counts: families=%d series=%d, want 78 families / 84 series", typeLines, seriesLines)
	}
	if correlationsVal < 2 {
		t.Fatalf("expected cross-worker correlations >= 2 in /control/metrics, got %d", correlationsVal)
	}
	for _, want := range []string{
		`ouroboros_info{version="v8.1.0"`,
		"ouroboros_mqtt_probes_total 1\n",
		"ouroboros_agent_trap_probes_total 3\n",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 7. Verify GET /control/attack-graph captures mqtt & agent_trap protocols, channels, and MITRE T1213/T1592/T1595/T1078.
	_, agBody := doHTTP(http.MethodGet, obsBase+"/control/attack-graph", "", "console-ui/6.4",
		map[string]string{"Authorization": "Bearer " + consoleKey}, "", http.StatusOK)
	var liveGraph console.AttackGraph
	if err := json.Unmarshal(agBody, &liveGraph); err != nil {
		t.Fatalf("unmarshal /control/attack-graph: %v\nraw=%s", err, string(agBody))
	}
	if liveGraph.SchemaVersion != console.AttackGraphSchemaVersion || liveGraph.Meta.CrossWorkerEdges < 1 {
		t.Fatalf("unexpected /control/attack-graph header: schema=%q meta=%+v", liveGraph.SchemaVersion, liveGraph.Meta)
	}
	graphProtos := make(map[string]bool)
	graphChannels := make(map[string]bool)
	graphMITRE := make(map[string]bool)
	for _, n := range liveGraph.Nodes {
		switch n.Kind {
		case "protocol":
			graphProtos[n.Attributes["protocol"]] = true
		case "channel":
			graphChannels[n.Attributes["channel"]] = true
		case "mitre":
			graphMITRE[n.Attributes["technique_id"]] = true
		}
	}
	for _, p := range []string{"mqtt", "agent_trap"} {
		if !graphProtos[p] {
			t.Fatalf("/control/attack-graph missing protocol %q: %+v", p, graphProtos)
		}
		if !graphChannels[p] {
			t.Fatalf("/control/attack-graph missing channel %q: %+v", p, graphChannels)
		}
	}
	for _, mid := range []string{"T1213", "T1592", "T1595", "T1078"} {
		if !graphMITRE[mid] {
			t.Fatalf("/control/attack-graph missing MITRE %q: %+v", mid, graphMITRE)
		}
	}

	// 8. Verify GET /control/timeline captures cross-worker MQTT (Ch35) & Agent Trap (Ch36) lineages + 304 ETag.
	tlResp, tlBody := doHTTP(http.MethodGet, obsBase+"/control/timeline", "", "console-ui/6.4",
		map[string]string{"Authorization": "Bearer " + consoleKey}, "", http.StatusOK)
	tlETag := tlResp.Header.Get("ETag")
	if !strings.HasPrefix(tlETag, `W/"timeline-v1-`) {
		t.Fatalf("unexpected /control/timeline ETag: %q", tlETag)
	}
	var liveTL console.TimelineReport
	if err := json.Unmarshal(tlBody, &liveTL); err != nil {
		t.Fatalf("unmarshal /control/timeline JSON: %v\nraw=%s", err, string(tlBody))
	}
	if liveTL.SchemaVersion != console.TimelineSchemaVersion ||
		len(liveTL.PhaseSummary) == 0 ||
		len(liveTL.TokenLineages) == 0 ||
		liveTL.Meta.CrossWorkerHops < 1 ||
		liveTL.Meta.CrossProtocolHops < 1 {
		t.Fatalf("unexpected live /control/timeline report: schema=%q meta=%+v phases=%d lineages=%d",
			liveTL.SchemaVersion, liveTL.Meta, len(liveTL.PhaseSummary), len(liveTL.TokenLineages))
	}
	var liveHasMQTTLineage, liveHasAgentTrapLineage bool
	for _, lin := range liveTL.TokenLineages {
		if lin.CrossWorker && lin.CrossProtocol && (lin.Channel == "mqtt" || lin.MintedProtocol == "mqtt" || lin.RedeemedProtocol == "mqtt") {
			liveHasMQTTLineage = true
		}
		if lin.CrossWorker && lin.Channel == "agent_trap" && (lin.TokenID == tvAgentCard.TokenID || lin.TokenID == tvOpenAPI.TokenID) {
			liveHasAgentTrapLineage = true
		}
	}
	if !liveHasMQTTLineage || !liveHasAgentTrapLineage {
		t.Fatalf("live /control/timeline missing expected lineages (mqtt=%v agent_trap=%v): %+v",
			liveHasMQTTLineage, liveHasAgentTrapLineage, liveTL.TokenLineages)
	}
	tl304Resp, tl304Body := doHTTP(http.MethodGet, obsBase+"/control/timeline", "", "console-ui/6.4",
		map[string]string{
			"Authorization": "Bearer " + consoleKey,
			"If-None-Match": tlETag,
		}, "", http.StatusNotModified)
	if len(tl304Body) != 0 || tl304Resp.Header.Get("ETag") != tlETag {
		t.Fatalf("expected 304 empty body with matching ETag %q, got len=%d etag=%q", tlETag, len(tl304Body), tl304Resp.Header.Get("ETag"))
	}

	// 9. Run live `ouroboros doctor` across all 7 default checks against the running 78-family console -> 7/7 PASS!
	var docOut bytes.Buffer
	if err := run(ctx, []string{
		"doctor",
		"-scenario", scenarioFile,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 7-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal 7-check doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 7 || docRep.PassCount != 7 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 7/7 PASS v8.1.0 doctor report, got %+v\nraw=%s", docRep, docOut.String())
	}
	if docRep.Checks[6].Name != "live_console_probe" || !docRep.Checks[6].Passed || !strings.Contains(docRep.Checks[6].Detail, "78/78") {
		t.Fatalf("unexpected live_console_probe check: %+v", docRep.Checks[6])
	}
	for _, sec := range []string{consoleKey, fedSecret} {
		if strings.Contains(docOut.String(), sec) {
			t.Fatalf("secret leaked in v8.1.0 doctor output")
		}
	}

	// =========================================================================
	// Part D: Graceful Shutdown, OCSF v8.1.0 Log & Offline Forensics
	// =========================================================================

	// 10. Graceful shutdown drains HTTP + Console + MQTT decoy and flushes OCSF v8.1.0 log.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with MQTT decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{
		`"v8.1.0"`,
		`"mqtt_decoy"`,
		`"/mqtt/publish"`,
		`"MQTT"`,
		`"agent_trap_card"`,
		`"agent_trap_llms_index"`,
		`"agent_trap_openapi"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
	if strings.Contains(logText, mqttPass) {
		t.Fatalf("OCSF log leaked plaintext MQTT CONNECT password!")
	}

	// 11. Offline `ouroboros forensics -format timeline-json`, `json`, and `sigma` detect mqtt & agent_trap.
	var tlJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "timeline-json", "-out", "-"}, &tlJSONOut); err != nil {
		t.Fatalf("ouroboros forensics timeline-json failed: %v", err)
	}
	var offTL forensics.TimelineReport
	if err := json.Unmarshal(tlJSONOut.Bytes(), &offTL); err != nil {
		t.Fatalf("unmarshal forensics timeline-json: %v\nraw=%s", err, tlJSONOut.String())
	}
	if offTL.SchemaVersion != forensics.TimelineSchemaVersion ||
		len(offTL.PhaseSummary) == 0 ||
		len(offTL.TokenLineages) == 0 ||
		offTL.Meta.CrossWorkerHops < 1 ||
		offTL.Meta.CrossProtocolHops < 1 {
		t.Fatalf("unexpected offline timeline-json report: schema=%q meta=%+v phases=%d lineages=%d",
			offTL.SchemaVersion, offTL.Meta, len(offTL.PhaseSummary), len(offTL.TokenLineages))
	}
	var offHasMQTTProto, offHasAgentTrapProto bool
	offMITRE := make(map[string]bool)
	for _, ev := range offTL.Events {
		if ev.Protocol == "mqtt" {
			offHasMQTTProto = true
		}
		if ev.Protocol == "agent_trap" {
			offHasAgentTrapProto = true
		}
		for _, mid := range ev.MITREIDs {
			offMITRE[mid] = true
		}
	}
	if !offHasMQTTProto || !offHasAgentTrapProto {
		t.Fatalf("offline timeline-json missing expected protocols: mqtt=%v agent_trap=%v", offHasMQTTProto, offHasAgentTrapProto)
	}
	for _, mid := range []string{"T1213", "T1592", "T1595", "T1078"} {
		if !offMITRE[mid] {
			t.Fatalf("offline timeline-json missing MITRE %q: %+v", mid, offMITRE)
		}
	}
	var offHasCrossProtoMQTTLineage, offHasRedeemedMQTTChannel, offHasRedeemedAgentTrap bool
	for _, lin := range offTL.TokenLineages {
		hasMQTTHop := lin.MintedProtocol == "mqtt" || lin.RedeemedProtocol == "mqtt"
		for _, h := range lin.Hops {
			if h.Protocol == "mqtt" {
				hasMQTTHop = true
				break
			}
		}
		if lin.CrossWorker && lin.CrossProtocol && len(lin.Hops) >= 2 && hasMQTTHop {
			offHasCrossProtoMQTTLineage = true
		}
		if lin.TokenID == tvMQTT.TokenID && lin.Channel == "mqtt" && lin.CrossWorker && lin.RedeemedBy != "" && len(lin.Hops) >= 2 {
			offHasRedeemedMQTTChannel = true
		}
		if (lin.TokenID == tvAgentCard.TokenID || lin.TokenID == tvOpenAPI.TokenID) && lin.Channel == "agent_trap" && lin.CrossWorker && lin.RedeemedBy != "" && len(lin.Hops) >= 2 {
			offHasRedeemedAgentTrap = true
		}
	}
	if !offHasCrossProtoMQTTLineage || !offHasRedeemedMQTTChannel || !offHasRedeemedAgentTrap {
		t.Fatalf("offline timeline-json missing expected lineages (crossProtoMQTT=%v redeemedCh35=%v redeemedCh36=%v): %+v",
			offHasCrossProtoMQTTLineage, offHasRedeemedMQTTChannel, offHasRedeemedAgentTrap, offTL.TokenLineages)
	}

	var fJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "json", "-out", "-"}, &fJSONOut); err != nil {
		t.Fatalf("ouroboros forensics json failed: %v", err)
	}
	var fRep forensics.Report
	if err := json.Unmarshal(fJSONOut.Bytes(), &fRep); err != nil {
		t.Fatalf("unmarshal forensics json: %v\nraw=%s", err, fJSONOut.String())
	}
	if !slices.Contains(fRep.Summary.Protocols, "mqtt") || !slices.Contains(fRep.Summary.Protocols, "agent_trap") {
		t.Fatalf("forensics json protocols missing mqtt/agent_trap: %v", fRep.Summary.Protocols)
	}

	var sigmaOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "sigma", "-out", "-"}, &sigmaOut); err != nil {
		t.Fatalf("ouroboros forensics sigma failed: %v", err)
	}
	sigmaText := sigmaOut.String()
	for _, want := range []string{"mqtt_decoy", "agent_trap_", "attack.t1213", "attack.t1592"} {
		if !strings.Contains(sigmaText, want) {
			t.Errorf("forensics sigma output missing %q:\n%s", want, sigmaText)
		}
	}
}

func writePrivateTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatalf("chmod 0600 %s: %v", path, err)
		}
	}
}

func TestSIEMAndEvidenceCLIFlagValidationV700(t *testing.T) {
	dir := t.TempDir()

	const (
		goodEvidenceSecret = "V70EvidenceKeyNeverLeakInError0123456789ABCDEF"
		goodSIEMToken      = "V70SIEMTokenNeverLeakInError9876543210ZYXWVU"
		shortSecret        = "TooShortKeyNeverLeak12345"
		urlUserSecret      = "URLUserPassNeverLeak777"
		urlQuerySecret     = "URLQueryTokNeverLeak888"
	)

	evKeyFile := filepath.Join(dir, "evidence.key")
	shortKeyFile := filepath.Join(dir, "short.key")
	tokFile := filepath.Join(dir, "siem.token")
	badTokFile := filepath.Join(dir, "bad.token")
	spoolFile := filepath.Join(dir, "siem.ndjson")
	sampleLog := filepath.Join(dir, "sample.jsonl")

	writePrivateTestFile(t, evKeyFile, []byte(goodEvidenceSecret+"\n"))
	writePrivateTestFile(t, shortKeyFile, []byte(shortSecret+"\n"))
	writePrivateTestFile(t, tokFile, []byte(goodSIEMToken+"\n"))
	writePrivateTestFile(t, badTokFile, []byte("bad token with space\n"))
	if err := os.WriteFile(sampleLog, []byte(`{"record_type":"event","event":{"seq":1,"at":"2026-12-31T12:00:00Z","campaign_id":"camp-v70","worker_id":"w-1","ip":"198.51.100.70","method":"GET","path":"/.env","route_kind":"recon_env","depth":1,"status":200}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. serve flag mutual exclusion & validation must return exit code 2 and never leak secrets.
	serveBadCases := [][]string{
		{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-siem-format", "ecs"},
		{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-siem-url", "file://" + spoolFile},
		{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-siem-token-file", tokFile},
		{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-siem-index", "secops"},
		{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-siem-format", "ecs", "-siem-url", "file://" + spoolFile, "-siem-index", "secops"},
		{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-siem-format", "xml", "-siem-url", "file://" + spoolFile},
		{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-siem-format", "ecs", "-siem-url", "ftp://u:" + urlUserSecret + "@127.0.0.1:9999/ingest?token=" + urlQuerySecret},
		{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-siem-format", "splunk-hec", "-siem-url", "http://127.0.0.1:19999/hec", "-siem-token-file", badTokFile},
		{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-siem-format", "splunk-hec", "-siem-url", "http://127.0.0.1:19999/hec", "-siem-token-file", filepath.Join(dir, "missing.tok")},
		{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-evidence-key-file", evKeyFile},
		{"serve", "-listen", "127.0.0.1:0", "-console", "127.0.0.1:0", "-evidence-key-file", shortKeyFile},
		{"serve", "-listen", "127.0.0.1:0", "-console", "127.0.0.1:0", "-evidence-key-file", filepath.Join(dir, "missing.key")},
	}
	for _, args := range serveBadCases {
		var out bytes.Buffer
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := run(ctx, args, &out)
		if exitCodeOf(err) != 2 {
			t.Fatalf("args=%v: got exit=%d (err=%v), want 2", args, exitCodeOf(err), err)
		}
		combined := out.String()
		if err != nil {
			combined += "\n" + err.Error()
		}
		for _, secret := range []string{goodEvidenceSecret, goodSIEMToken, shortSecret, urlUserSecret, urlQuerySecret} {
			if strings.Contains(combined, secret) {
				t.Fatalf("args=%v leaked secret %q in output/error: %s", args, secret, combined)
			}
		}
	}

	// 2. forensics flag mutual exclusion must return exit code 2.
	forensicsBadCases := [][]string{
		{"forensics", "-in", sampleLog, "-format", "json", "-evidence-key-file", evKeyFile},
		{"forensics", "-in", sampleLog, "-format", "ecs", "-siem-index", "secops"},
		{"forensics", "-in", sampleLog, "-format", "bundle", "-evidence-key-file", shortKeyFile},
		{"forensics", "-in", sampleLog, "-format", "xml"},
	}
	for _, args := range forensicsBadCases {
		var out bytes.Buffer
		err := run(context.Background(), args, &out)
		if exitCodeOf(err) != 2 {
			t.Fatalf("args=%v: got exit=%d (err=%v), want 2", args, exitCodeOf(err), err)
		}
		if err != nil && strings.Contains(err.Error(), shortSecret) {
			t.Fatalf("forensics error leaked secret: %v", err)
		}
	}

	// 3. verify-evidence bad args / missing file / invalid key must return exit code 2.
	verifyBadCases := [][]string{
		{"verify-evidence"},
		{"verify-evidence", "-unknown-flag"},
		{"verify-evidence", "-bundle", filepath.Join(dir, "nonexistent.tar.gz")},
		{"verify-evidence", "-bundle", filepath.Join(dir, "nonexistent.tar.gz"), "extra-pos"},
		{"verify-evidence", "-bundle", sampleLog, "-key-file", shortKeyFile},
		{"verify-evidence", "-bundle", sampleLog, "-key-file", filepath.Join(dir, "missing.key")},
	}
	for _, args := range verifyBadCases {
		var out bytes.Buffer
		err := run(context.Background(), args, &out)
		if exitCodeOf(err) != 2 {
			t.Fatalf("args=%v: got exit=%d (err=%v), want 2", args, exitCodeOf(err), err)
		}
		if err != nil && strings.Contains(err.Error(), shortSecret) {
			t.Fatalf("verify-evidence error leaked secret: %v", err)
		}
	}

	// 4. Non-Windows permission checks (0644) and symlinks must be rejected with exit code 2.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		wideEvKey := filepath.Join(dir, "wide-evidence.key")
		if err := os.WriteFile(wideEvKey, []byte(goodEvidenceSecret+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(wideEvKey, 0o644); err != nil {
			t.Fatal(err)
		}
		wideTok := filepath.Join(dir, "wide-siem.token")
		if err := os.WriteFile(wideTok, []byte(goodSIEMToken+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(wideTok, 0o644); err != nil {
			t.Fatal(err)
		}
		linkKey := filepath.Join(dir, "link-evidence.key")
		if err := os.Symlink(evKeyFile, linkKey); err != nil {
			t.Fatal(err)
		}

		for _, args := range [][]string{
			{"serve", "-listen", "127.0.0.1:0", "-console", "127.0.0.1:0", "-evidence-key-file", wideEvKey},
			{"serve", "-listen", "127.0.0.1:0", "-console", "127.0.0.1:0", "-evidence-key-file", linkKey},
			{"serve", "-listen", "127.0.0.1:0", "-console", "off", "-siem-format", "splunk-hec", "-siem-url", "http://127.0.0.1:19999/hec", "-siem-token-file", wideTok},
			{"verify-evidence", "-bundle", sampleLog, "-key-file", wideEvKey},
			{"verify-evidence", "-bundle", sampleLog, "-key-file", linkKey},
		} {
			var out bytes.Buffer
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			err := run(ctx, args, &out)
			if exitCodeOf(err) != 2 {
				t.Fatalf("perm/symlink args=%v: got exit=%d (err=%v), want 2", args, exitCodeOf(err), err)
			}
			combined := out.String()
			if err != nil {
				combined += "\n" + err.Error()
			}
			if strings.Contains(combined, goodEvidenceSecret) || strings.Contains(combined, goodSIEMToken) {
				t.Fatalf("perm/symlink args=%v leaked secret: %s", args, combined)
			}
		}
	}
}

func TestServeSIEMSplunkHECHTTPAuthAndRedactionV700(t *testing.T) {
	dir := t.TempDir()

	const (
		hecToken       = "SplunkHECTokenV70NeverLeak_0123456789ABCDEF"
		urlUserPass    = "SplunkURLPassNeverLeak_999"
		urlQuerySecret = "SplunkQuerySecretNeverLeak_888"
		plaintextPwd   = "AttackerQueryPassNeverLeak_777"
		splunkIndex    = "ouroboros_secops_v70"
	)

	tokFile := filepath.Join(dir, "hec.token")
	writePrivateTestFile(t, tokFile, []byte(hecToken+"\n"))

	type capturedHEC struct {
		Auth        string
		ContentType string
		Body        string
	}
	var (
		hecMu       sync.Mutex
		hecRequests []capturedHEC
	)
	hecSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		hecMu.Lock()
		hecRequests = append(hecRequests, capturedHEC{
			Auth:        r.Header.Get("Authorization"),
			ContentType: r.Header.Get("Content-Type"),
			Body:        string(body),
		})
		hecMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"text":"Success","code":0}`)
	}))
	defer hecSrv.Close()

	parsedHEC, err := url.Parse(hecSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	rawSIEMURL := fmt.Sprintf("http://hecuser:%s@%s/services/collector/event?secret=%s", urlUserPass, parsedHEC.Host, urlQuerySecret)
	wantRedacted := fmt.Sprintf("http://%s/services/collector/event", parsedHEC.Host)

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-siem-format", "splunk-hec",
			"-siem-url", rawSIEMURL,
			"-siem-token-file", tokFile,
			"-siem-index", splunkIndex,
		}, &out)
	}()

	var targetURL, observerBase, observerKey string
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
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || observerKey == "" {
		cancel()
		t.Fatalf("failed to parse Splunk HEC startup banner:\n%s", out.String())
	}

	banner := out.String()
	wantBannerLine := fmt.Sprintf("SIEM Exporter: splunk-hec -> %s", wantRedacted)
	if !strings.Contains(banner, wantBannerLine) || !strings.Contains(banner, "auth=token-file") || !strings.Contains(banner, "index="+splunkIndex) {
		cancel()
		t.Fatalf("unexpected SIEM banner:\n%s", banner)
	}
	for _, secret := range []string{hecToken, urlUserPass, urlQuerySecret} {
		if strings.Contains(banner, secret) {
			cancel()
			t.Fatalf("startup banner leaked secret %q:\n%s", secret, banner)
		}
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	// Trigger live decoy interaction with a sensitive query parameter to verify zero plaintext leakage.
	resp, err := client.Get(base + "/.env?password=" + plaintextPwd + "&env=prod")
	if err != nil {
		t.Fatalf("GET /.env: %v", err)
	}
	envBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.env status=%d", resp.StatusCode)
	}

	var stolenTok string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "BOOTSTRAP_TOKEN=") {
			stolenTok = strings.TrimSpace(strings.TrimPrefix(line, "BOOTSTRAP_TOKEN="))
			break
		}
	}
	if stolenTok == "" {
		t.Fatalf("missing BOOTSTRAP_TOKEN in /.env:\n%s", string(envBody))
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/services", nil)
	req.Header.Set("Authorization", "Bearer "+stolenTok)
	r2, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/services: %v", err)
	}
	_, _ = io.ReadAll(r2.Body)
	_ = r2.Body.Close()

	// Wait until async Splunk HEC receives at least 2 records (event + signal).
	waitDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitDeadline) {
		hecMu.Lock()
		n := len(hecRequests)
		hecMu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	hecMu.Lock()
	captured := slices.Clone(hecRequests)
	hecMu.Unlock()
	if len(captured) < 2 {
		t.Fatalf("expected >= 2 Splunk HEC deliveries, got %d", len(captured))
	}

	var sawIndex, sawMITRE, sawSignal bool
	for i, item := range captured {
		if item.Auth != "Splunk "+hecToken {
			t.Fatalf("HEC request %d Authorization=%q, want %q", i, item.Auth, "Splunk "+hecToken)
		}
		if item.ContentType != "application/json" {
			t.Fatalf("HEC request %d Content-Type=%q, want application/json", i, item.ContentType)
		}
		if strings.Contains(item.Body, plaintextPwd) {
			t.Fatalf("HEC payload %d leaked plaintext query password: %s", i, item.Body)
		}
		var doc struct {
			Index      string `json:"index"`
			Source     string `json:"source"`
			SourceType string `json:"sourcetype"`
			Event      struct {
				RecordType string   `json:"record_type"`
				CampaignID string   `json:"campaign_id"`
				Protocol   string   `json:"protocol"`
				MITREIDs   []string `json:"mitre_ids"`
			} `json:"event"`
		}
		if err := json.Unmarshal([]byte(item.Body), &doc); err != nil {
			t.Fatalf("HEC payload %d invalid JSON: %v\nbody=%s", i, err, item.Body)
		}
		if doc.Index == splunkIndex {
			sawIndex = true
		}
		if doc.Source != "ouroboros" || doc.SourceType != "ouroboros:telemetry" {
			t.Fatalf("unexpected HEC envelope metadata: %+v", doc)
		}
		if len(doc.Event.MITREIDs) > 0 {
			sawMITRE = true
		}
		if doc.Event.RecordType == "signal" {
			sawSignal = true
		}
	}
	if !sawIndex || !sawMITRE || !sawSignal {
		t.Fatalf("HEC assertions failed: sawIndex=%v sawMITRE=%v sawSignal=%v", sawIndex, sawMITRE, sawSignal)
	}

	// Verify /control/cluster exposes redacted SIEM status without leaking secrets.
	cReq, _ := http.NewRequest(http.MethodGet, obsBase+"/control/cluster", nil)
	cReq.Header.Set("Authorization", "Bearer "+observerKey)
	cResp, err := client.Do(cReq)
	if err != nil {
		t.Fatalf("GET /control/cluster: %v", err)
	}
	cBody, _ := io.ReadAll(cResp.Body)
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /control/cluster status=%d", cResp.StatusCode)
	}
	for _, secret := range []string{hecToken, urlUserPass, urlQuerySecret} {
		if strings.Contains(string(cBody), secret) {
			t.Fatalf("/control/cluster leaked secret %q: %s", secret, string(cBody))
		}
	}
	var st console.ClusterState
	if err := json.Unmarshal(cBody, &st); err != nil {
		t.Fatalf("unmarshal /control/cluster: %v", err)
	}
	if !st.SIEM.Enabled || st.SIEM.Format != siem.FormatSplunkHEC || st.SIEM.TargetRedacted != wantRedacted || st.SIEM.Delivered < 2 || st.SIEM.Dropped != 0 {
		t.Fatalf("unexpected /control/cluster SIEM state: %+v", st.SIEM)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve graceful shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for serve shutdown")
	}
}

func TestServeSIEMECSEvidenceBundleCrossVerifyDoctorAndForensicsV700EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, _ := buildTestDefensePlanBytes(t, dir)

	const (
		consoleKey      = "V70E2EConsoleBearerKeyNeverLeak0123456789ABCDEF"
		fedSecret       = "V70E2EFederationHMACKeyNeverLeak0123456789ABCDE"
		evidenceKey     = "V70E2EEvidenceSigningKey32BPlusNeverLeak98765432"
		wrongKey        = "V70E2EWrongVerificationKey32BPlus0123456789ABCDE"
		plaintextSecret = "LiveAttackPlaintextPwdNeverLeak_V700"
	)
	expectedKeyID := forensics.EvidenceKeyID([]byte(evidenceKey))

	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	evidenceKeyFile := filepath.Join(dir, "evidence.key")
	wrongKeyFile := filepath.Join(dir, "wrong.key")
	spoolFile := filepath.Join(dir, "siem-ecs.ndjson")
	ocsfLogFile := filepath.Join(dir, "v70-e2e.ocsf.jsonl")

	writePrivateTestFile(t, consoleKeyFile, []byte(consoleKey+"\n"))
	writePrivateTestFile(t, fedKeyFile, []byte(fedSecret+"\n"))
	writePrivateTestFile(t, evidenceKeyFile, []byte(evidenceKey+"\n"))
	writePrivateTestFile(t, wrongKeyFile, []byte(wrongKey+"\n"))

	const cleanScenario = `{
  "version": "v70-e2e-v1",
  "product": "Aegis Telemetry Fabric",
  "org": "Aegis Systems Corp",
  "domain": "aegis-fabric.internal",
  "server_header": "aegis-edge/7.0",
  "token_prefix": "agf",
  "cookie_name": "agf_sid",
  "seed": 700700,
  "deep_loop_depth": 4,
  "regions": ["us-east-1", "eu-central-1"],
  "tiers": ["edge-ingress", "core-api", "audit-vault"],
  "services": [
    {
      "slug": "telemetry-ingest",
      "name": "Telemetry Ingest Gateway",
      "owner": "sec-platform",
      "port": 8080,
      "summary": "Collects internal telemetry streams and service discovery state."
    },
    {
      "slug": "artifact-vault",
      "name": "Artifact Signing Vault",
      "owner": "release-eng",
      "port": 8443,
      "summary": "Stores signed deployment manifests and audit metadata."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-aegis-sync",
      "role": "sync-operator",
      "scope": "read:telemetry read:secrets"
    },
    {
      "username": "audit-relay",
      "role": "auditor",
      "scope": "read:audit"
    }
  ]
}`
	scenarioFile := filepath.Join(dir, "clean-v70-scenario.json")
	if err := os.WriteFile(scenarioFile, []byte(cleanScenario), 0o644); err != nil {
		t.Fatal(err)
	}

	// Clean PEM TLS cert/key (>72h valid, zero OpSec markers) for 7/7 doctor PASS.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(70001),
		Subject: pkix.Name{
			CommonName:   "api.aegis-fabric.internal",
			Organization: []string{"Aegis Systems Corp"},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"api.aegis-fabric.internal"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "server.crt")
	tlsKeyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	writePrivateTestFile(t, tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	// 1. Launch live `ouroboros serve` with SIEM ECS file:// + 0600 evidence signing key + OCSF log.
	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-scenario", scenarioFile,
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-evidence-key-file", evidenceKeyFile,
			"-siem-format", "ecs",
			"-siem-url", "file://" + spoolFile,
			"-log", ocsfLogFile,
			"-log-format", "ocsf",
			"-trust-proxy",
		}, &out)
	}()

	var targetURL, observerBase string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase = strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}

	banner := out.String()
	for _, want := range []string{
		"Ouroboros v8.1.0",
		"SIEM Exporter: ecs -> file://" + spoolFile,
		"Evidence Signing: enabled (key_id=" + expectedKeyID + ")",
	} {
		if !strings.Contains(banner, want) {
			cancel()
			t.Fatalf("startup banner missing %q:\n%s", want, banner)
		}
	}
	for _, secret := range []string{consoleKey, evidenceKey} {
		if strings.Contains(banner, secret) {
			cancel()
			t.Fatalf("startup banner leaked secret %q:\n%s", secret, banner)
		}
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	// 2. Drive realistic multi-worker attack traffic across recon, agent trap, and HoneyToken redemption.
	doAttack := func(method, path, ip, ua, auth string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("User-Agent", ua)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(body)
	}

	status, envBody := doAttack(http.MethodGet, "/.env?password="+plaintextSecret+"&stage=recon", "198.51.100.201", "v70-recon-agent/1.0", "")
	if status != http.StatusOK {
		t.Fatalf("GET /.env status=%d", status)
	}
	var envTok string
	for _, line := range strings.Split(envBody, "\n") {
		if strings.HasPrefix(line, "BOOTSTRAP_TOKEN=") {
			envTok = strings.TrimSpace(strings.TrimPrefix(line, "BOOTSTRAP_TOKEN="))
			break
		}
	}
	if !strings.HasPrefix(envTok, "agf_") {
		t.Fatalf("missing agf_ HoneyToken in /.env:\n%s", envBody)
	}

	if st, _ := doAttack(http.MethodGet, "/.well-known/agent.json", "198.51.100.201", "v70-recon-agent/1.0", ""); st != http.StatusOK {
		t.Fatalf("GET /.well-known/agent.json status=%d", st)
	}
	// Second worker IP redeems HoneyToken to trigger cross-worker correlation + high/critical signals.
	if st, _ := doAttack(http.MethodGet, "/api/v1/services", "198.51.100.202", "v70-pivot-worker/2.0", "Bearer "+envTok); st != http.StatusOK {
		t.Fatalf("GET /api/v1/services redeem status=%d", st)
	}

	// 3. Wait for async SIEM delivery and verify /control/metrics (EXACTLY 78 families / 84 series).
	consoleReq := func(method, path string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, obsBase+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+consoleKey)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, body
	}

	parseMetricUint := func(metricsText, name string) (uint64, bool) {
		prefix := name + " "
		for _, line := range strings.Split(metricsText, "\n") {
			if strings.HasPrefix(line, prefix) {
				v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, prefix)), 10, 64)
				if err == nil {
					return v, true
				}
			}
		}
		return 0, false
	}

	var mText string
	var delivered uint64
	pollDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(pollDeadline) {
		mResp, mBody := consoleReq(http.MethodGet, "/control/metrics")
		if mResp.StatusCode != http.StatusOK {
			t.Fatalf("GET /control/metrics status=%d", mResp.StatusCode)
		}
		mText = string(mBody)
		if v, ok := parseMetricUint(mText, "ouroboros_siem_events_delivered_total"); ok && v > 0 {
			delivered = v
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if delivered == 0 {
		t.Fatalf("ouroboros_siem_events_delivered_total stayed 0:\n%s", mText)
	}

	var typeLines, seriesLines int
	for _, line := range strings.Split(mText, "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			typeLines++
		} else if line != "" && !strings.HasPrefix(line, "#") {
			seriesLines++
		}
	}
	if typeLines != 78 || seriesLines != 84 {
		t.Fatalf("OpenMetrics counts: families=%d series=%d, want 78 families / 84 series", typeLines, seriesLines)
	}
	for _, want := range []string{
		`ouroboros_info{version="v8.1.0"`,
		"ouroboros_siem_events_dropped_total 0\n",
		"ouroboros_evidence_bundles_exported_total 0\n",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 4. Verify GET /control/cluster exposes live `siem` state.
	clResp, clBody := consoleReq(http.MethodGet, "/control/cluster")
	if clResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /control/cluster status=%d", clResp.StatusCode)
	}
	var clState console.ClusterState
	if err := json.Unmarshal(clBody, &clState); err != nil {
		t.Fatalf("unmarshal /control/cluster: %v", err)
	}
	if clState.Build != "v8.1.0" || !clState.SIEM.Enabled || clState.SIEM.Format != "ecs" ||
		clState.SIEM.TargetRedacted != "file://"+spoolFile || clState.SIEM.Delivered == 0 ||
		clState.SIEM.Dropped != 0 || clState.SIEM.Errors != 0 {
		t.Fatalf("unexpected /control/cluster state: %+v", clState)
	}

	// 5. Run live `ouroboros doctor` across all 7 default checks -> 7/7 PASS (78 families).
	var docOut bytes.Buffer
	if err := run(context.Background(), []string{
		"doctor",
		"-scenario", scenarioFile,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 7-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 7 ||
		docRep.PassCount != 7 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 7/7 PASS v8.1.0 doctor report, got %+v", docRep)
	}
	if docRep.Checks[6].Name != "live_console_probe" || !docRep.Checks[6].Passed || !strings.Contains(docRep.Checks[6].Detail, "78/78") {
		t.Fatalf("unexpected live_console_probe check: %+v", docRep.Checks[6])
	}

	// 6. Exercise HEAD then GET /control/incident-bundle.tar.gz and verify headers + counter increment.
	headResp, headBody := consoleReq(http.MethodHead, "/control/incident-bundle.tar.gz")
	if headResp.StatusCode != http.StatusOK || len(headBody) != 0 {
		t.Fatalf("HEAD /control/incident-bundle.tar.gz status=%d bodyLen=%d", headResp.StatusCode, len(headBody))
	}
	if headResp.Header.Get("X-Ouroboros-Evidence-Signed") != "true" {
		t.Fatalf("HEAD X-Ouroboros-Evidence-Signed=%q, want true", headResp.Header.Get("X-Ouroboros-Evidence-Signed"))
	}
	_, mAfterHead := consoleReq(http.MethodGet, "/control/metrics")
	if !strings.Contains(string(mAfterHead), "ouroboros_evidence_bundles_exported_total 0\n") {
		t.Fatalf("HEAD incremented ouroboros_evidence_bundles_exported_total unexpectedly")
	}

	evResp, liveArchive := consoleReq(http.MethodGet, "/control/incident-bundle.tar.gz")
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /control/incident-bundle.tar.gz status=%d", evResp.StatusCode)
	}
	headerSHA := evResp.Header.Get("X-Ouroboros-Evidence-SHA256")
	headerSigned := evResp.Header.Get("X-Ouroboros-Evidence-Signed")
	headerBundleID := evResp.Header.Get("X-Ouroboros-Evidence-Bundle-ID")
	sumLive := sha256.Sum256(liveArchive)
	gotLiveSHA := hex.EncodeToString(sumLive[:])
	if headerSigned != "true" || headerSHA != gotLiveSHA || !strings.HasPrefix(headerBundleID, "evid-") {
		t.Fatalf("unexpected evidence headers: signed=%q sha=%q(want %q) bundle_id=%q",
			headerSigned, headerSHA, gotLiveSHA, headerBundleID)
	}
	_, mAfterGet := consoleReq(http.MethodGet, "/control/metrics")
	if !strings.Contains(string(mAfterGet), "ouroboros_evidence_bundles_exported_total 1\n") {
		t.Fatalf("GET /control/incident-bundle.tar.gz did not increment ouroboros_evidence_bundles_exported_total to 1")
	}

	liveBundlePath := filepath.Join(dir, "live-evidence.tar.gz")
	if err := os.WriteFile(liveBundlePath, liveArchive, 0o644); err != nil {
		t.Fatal(err)
	}

	// 7. Cross-verify live console bundle using standalone `ouroboros verify-evidence`.
	var verJSONOut bytes.Buffer
	verErr := run(context.Background(), []string{
		"verify-evidence",
		"-bundle", liveBundlePath,
		"-key-file", evidenceKeyFile,
		"-require-signed",
		"-json",
	}, &verJSONOut)
	if exitCodeOf(verErr) != 0 {
		t.Fatalf("verify-evidence live bundle failed: exit=%d err=%v out=%s", exitCodeOf(verErr), verErr, verJSONOut.String())
	}
	if strings.Contains(verJSONOut.String(), evidenceKey) {
		t.Fatalf("verify-evidence JSON leaked signing key!")
	}
	var liveVerRes forensics.EvidenceVerifyResult
	if err := json.Unmarshal(verJSONOut.Bytes(), &liveVerRes); err != nil {
		t.Fatalf("unmarshal verify-evidence JSON: %v\nraw=%s", err, verJSONOut.String())
	}
	if !liveVerRes.Valid ||
		liveVerRes.SchemaVersion != forensics.EvidenceSchemaVersion ||
		liveVerRes.Version != "v8.1.0" ||
		liveVerRes.Source != forensics.EvidenceSourceConsoleLive ||
		!liveVerRes.Signed ||
		!liveVerRes.SignatureVerified ||
		liveVerRes.KeyID != expectedKeyID ||
		liveVerRes.BundleID != headerBundleID ||
		liveVerRes.ArchiveSHA256 != headerSHA ||
		liveVerRes.FileCount != 7 {
		t.Fatalf("unexpected live verify-evidence result: %+v", liveVerRes)
	}

	// Human-readable text mode PASS.
	var verTextOut bytes.Buffer
	if err := run(context.Background(), []string{
		"verify-evidence",
		"-bundle", liveBundlePath,
		"-key-file", evidenceKeyFile,
		"-require-signed",
	}, &verTextOut); err != nil {
		t.Fatalf("verify-evidence text mode failed: %v\nout=%s", err, verTextOut.String())
	}
	for _, want := range []string{"PASS", "console_live", "verified=true", expectedKeyID, headerBundleID} {
		if !strings.Contains(verTextOut.String(), want) {
			t.Fatalf("verify-evidence text output missing %q:\n%s", want, verTextOut.String())
		}
	}
	if strings.Contains(verTextOut.String(), evidenceKey) {
		t.Fatalf("verify-evidence text output leaked signing key!")
	}

	// Tamper 1 byte -> verify-evidence MUST return exit code 1.
	tamperedArchive := slices.Clone(liveArchive)
	tamperedArchive[len(tamperedArchive)/2] ^= 0x01
	tamperedPath := filepath.Join(dir, "tampered-evidence.tar.gz")
	if err := os.WriteFile(tamperedPath, tamperedArchive, 0o644); err != nil {
		t.Fatal(err)
	}
	var tamperOut bytes.Buffer
	tamperErr := run(context.Background(), []string{
		"verify-evidence",
		"-bundle", tamperedPath,
		"-key-file", evidenceKeyFile,
		"-require-signed",
		"-json",
	}, &tamperOut)
	if exitCodeOf(tamperErr) != 1 {
		t.Fatalf("tampered bundle verify-evidence exit=%d (err=%v), want 1", exitCodeOf(tamperErr), tamperErr)
	}
	var tamperRes forensics.EvidenceVerifyResult
	if err := json.Unmarshal(tamperOut.Bytes(), &tamperRes); err != nil || tamperRes.Valid {
		t.Fatalf("tampered verify-evidence JSON invalid or Valid=true: err=%v res=%+v", err, tamperRes)
	}

	// Wrong key -> verify-evidence MUST return exit code 1.
	var wrongKeyOut bytes.Buffer
	wrongKeyErr := run(context.Background(), []string{
		"verify-evidence",
		"-bundle", liveBundlePath,
		"-key-file", wrongKeyFile,
		"-require-signed",
	}, &wrongKeyOut)
	if exitCodeOf(wrongKeyErr) != 1 {
		t.Fatalf("wrong key verify-evidence exit=%d (err=%v), want 1", exitCodeOf(wrongKeyErr), wrongKeyErr)
	}

	// 8. Graceful shutdown via context cancellation (LIFO: store.Close() then siemDisp.Close()).
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve graceful shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for serve shutdown")
	}

	// 9. Validate SIEM ECS spool file is 0600, valid ECS 8.11.0 NDJSON, and zero plaintext password leaks.
	spoolInfo, err := os.Stat(spoolFile)
	if err != nil {
		t.Fatalf("stat SIEM spool file: %v", err)
	}
	if runtime.GOOS != "windows" && spoolInfo.Mode().Perm()&0177 != 0 {
		t.Fatalf("SIEM spool file mode %o is not owner-only 0600", spoolInfo.Mode().Perm())
	}
	spoolRaw, err := os.ReadFile(spoolFile)
	if err != nil {
		t.Fatalf("read SIEM spool file: %v", err)
	}
	if strings.Contains(string(spoolRaw), plaintextSecret) {
		t.Fatalf("SIEM ECS spool file leaked plaintext query password!")
	}
	spoolLines := strings.Split(strings.TrimSpace(string(spoolRaw)), "\n")
	if len(spoolLines) < 3 {
		t.Fatalf("expected >= 3 ECS NDJSON records in spool file, got %d", len(spoolLines))
	}
	var campID string
	var ecsHasMITRE, ecsHasSignal bool
	for i, line := range spoolLines {
		var doc struct {
			Timestamp string `json:"@timestamp"`
			ECS       struct {
				Version string `json:"version"`
			} `json:"ecs"`
			Event struct {
				Module string `json:"module"`
				Kind   string `json:"kind"`
			} `json:"event"`
			Threat *struct {
				Framework string `json:"framework"`
				Technique struct {
					ID []string `json:"id"`
				} `json:"technique"`
			} `json:"threat"`
			Ouroboros struct {
				RecordType string `json:"record_type"`
				CampaignID string `json:"campaign_id"`
			} `json:"ouroboros"`
		}
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			t.Fatalf("ECS spool line %d invalid JSON: %v\nline=%s", i, err, line)
		}
		if doc.Timestamp == "" || doc.ECS.Version != siem.ECSVersion || doc.Event.Module != "ouroboros" {
			t.Fatalf("ECS spool line %d missing core ECS fields: %+v", i, doc)
		}
		if campID == "" && doc.Ouroboros.CampaignID != "" {
			campID = doc.Ouroboros.CampaignID
		}
		if doc.Threat != nil && len(doc.Threat.Technique.ID) > 0 {
			ecsHasMITRE = true
		}
		if doc.Ouroboros.RecordType == "signal" {
			ecsHasSignal = true
		}
	}
	if campID == "" || !ecsHasMITRE || !ecsHasSignal {
		t.Fatalf("ECS spool missing expected attributes: campID=%q hasMITRE=%v hasSignal=%v", campID, ecsHasMITRE, ecsHasSignal)
	}

	// 10. Execute ALL 4 offline SIEM conversions (`cef`, `syslog`, `splunk-hec`, `ecs`) from OCSF log.
	var cefOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", ocsfLogFile, "-format", "cef", "-out", "-"}, &cefOut); err != nil {
		t.Fatalf("forensics cef failed: %v", err)
	}
	cefLines := strings.Split(strings.TrimSpace(cefOut.String()), "\n")
	if len(cefLines) < 3 {
		t.Fatalf("expected >= 3 CEF lines, got %d", len(cefLines))
	}
	for i, line := range cefLines {
		if !strings.HasPrefix(line, "CEF:0|Ouroboros|ActiveDefense|v8.1.0|") {
			t.Fatalf("CEF line %d invalid prefix: %s", i, line)
		}
	}

	var syslogOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", ocsfLogFile, "-format", "syslog", "-out", "-"}, &syslogOut); err != nil {
		t.Fatalf("forensics syslog failed: %v", err)
	}
	syslogLines := strings.Split(strings.TrimSpace(syslogOut.String()), "\n")
	if len(syslogLines) < 3 {
		t.Fatalf("expected >= 3 syslog lines, got %d", len(syslogLines))
	}
	for i, line := range syslogLines {
		if !strings.HasPrefix(line, "<13") || !strings.Contains(line, "[ouroboros@32473 ") {
			t.Fatalf("syslog line %d invalid RFC5424 format: %s", i, line)
		}
	}

	var splunkOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", ocsfLogFile, "-format", "splunk-hec", "-siem-index", "offline_secops", "-out", "-"}, &splunkOut); err != nil {
		t.Fatalf("forensics splunk-hec failed: %v", err)
	}
	splunkLines := strings.Split(strings.TrimSpace(splunkOut.String()), "\n")
	if len(splunkLines) < 3 {
		t.Fatalf("expected >= 3 splunk-hec lines, got %d", len(splunkLines))
	}
	for i, line := range splunkLines {
		var hecDoc struct {
			Index string `json:"index"`
		}
		if err := json.Unmarshal([]byte(line), &hecDoc); err != nil || hecDoc.Index != "offline_secops" {
			t.Fatalf("splunk-hec line %d invalid: err=%v line=%s", i, err, line)
		}
	}

	ecsFileOut := filepath.Join(dir, "offline.ecs.ndjson")
	var ecsSummary bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", ocsfLogFile, "-format", "ecs", "-campaign", campID, "-out", ecsFileOut}, &ecsSummary); err != nil {
		t.Fatalf("forensics ecs file output failed: %v", err)
	}
	if !strings.Contains(ecsSummary.String(), "Forensics (ecs):") {
		t.Fatalf("unexpected ecs summary: %s", ecsSummary.String())
	}
	ecsFileRaw, err := os.ReadFile(ecsFileOut)
	if err != nil {
		t.Fatalf("read offline ecs file: %v", err)
	}
	ecsLines := strings.Split(strings.TrimSpace(string(ecsFileRaw)), "\n")
	if len(ecsLines) < 3 {
		t.Fatalf("expected >= 3 offline ECS lines for campaign %s, got %d", campID, len(ecsLines))
	}
	for i, line := range ecsLines {
		var doc struct {
			ECS struct {
				Version string `json:"version"`
			} `json:"ecs"`
			Ouroboros struct {
				CampaignID string `json:"campaign_id"`
			} `json:"ouroboros"`
		}
		if err := json.Unmarshal([]byte(line), &doc); err != nil || doc.ECS.Version != siem.ECSVersion || doc.Ouroboros.CampaignID != campID {
			t.Fatalf("offline ECS line %d invalid: err=%v doc=%+v", i, err, doc)
		}
	}

	// 11. Export offline signed evidence bundle & verify via `ouroboros verify-evidence` -> source="forensics_offline", exit 0.
	offBundlePath := filepath.Join(dir, "offline-signed.tar.gz")
	var offBundleOut bytes.Buffer
	if err := run(context.Background(), []string{
		"forensics",
		"-in", ocsfLogFile,
		"-format", "bundle",
		"-campaign", campID,
		"-evidence-key-file", evidenceKeyFile,
		"-out", offBundlePath,
	}, &offBundleOut); err != nil {
		t.Fatalf("forensics bundle failed: %v", err)
	}
	if !strings.Contains(offBundleOut.String(), "Forensics (bundle):") || !strings.Contains(offBundleOut.String(), "key_id="+expectedKeyID) {
		t.Fatalf("unexpected forensics bundle summary: %s", offBundleOut.String())
	}
	if strings.Contains(offBundleOut.String(), evidenceKey) {
		t.Fatalf("forensics bundle summary leaked signing key!")
	}

	var offVerOut bytes.Buffer
	offVerErr := run(context.Background(), []string{
		"verify-evidence",
		"-bundle", offBundlePath,
		"-key-file", evidenceKeyFile,
		"-require-signed",
		"-json",
	}, &offVerOut)
	if exitCodeOf(offVerErr) != 0 {
		t.Fatalf("verify-evidence offline bundle failed: exit=%d err=%v out=%s", exitCodeOf(offVerErr), offVerErr, offVerOut.String())
	}
	var offVerRes forensics.EvidenceVerifyResult
	if err := json.Unmarshal(offVerOut.Bytes(), &offVerRes); err != nil {
		t.Fatalf("unmarshal offline verify-evidence JSON: %v\nraw=%s", err, offVerOut.String())
	}
	if !offVerRes.Valid ||
		offVerRes.SchemaVersion != forensics.EvidenceSchemaVersion ||
		offVerRes.Version != "v8.1.0" ||
		offVerRes.Source != forensics.EvidenceSourceForensicsOffline ||
		offVerRes.CampaignFilter != campID ||
		!offVerRes.Signed ||
		!offVerRes.SignatureVerified ||
		offVerRes.KeyID != expectedKeyID ||
		offVerRes.FileCount != 6 {
		t.Fatalf("unexpected offline verify-evidence result: %+v", offVerRes)
	}

	// 12. Unsigned offline bundle verifies with exit 0 without -require-signed, and fails with exit 1 with -require-signed.
	unsignedBundlePath := filepath.Join(dir, "offline-unsigned.tar.gz")
	if err := run(context.Background(), []string{
		"forensics",
		"-in", ocsfLogFile,
		"-format", "bundle",
		"-out", unsignedBundlePath,
	}, &bytes.Buffer{}); err != nil {
		t.Fatalf("forensics unsigned bundle failed: %v", err)
	}
	var unsignedPassOut bytes.Buffer
	if err := run(context.Background(), []string{"verify-evidence", "-bundle", unsignedBundlePath, "-json"}, &unsignedPassOut); exitCodeOf(err) != 0 {
		t.Fatalf("verify-evidence unsigned bundle failed: exit=%d err=%v", exitCodeOf(err), err)
	}
	var unsignedFailOut bytes.Buffer
	if err := run(context.Background(), []string{"verify-evidence", "-bundle", unsignedBundlePath, "-require-signed"}, &unsignedFailOut); exitCodeOf(err) != 1 {
		t.Fatalf("verify-evidence unsigned bundle with -require-signed exit=%d (err=%v), want 1", exitCodeOf(err), err)
	}
}

func TestToEngineSOCKSProbe(t *testing.T) {
	// Guard: neither socksdecoy.Probe nor engine.SOCKSProbe may expose a plaintext password field.
	for _, typ := range []reflect.Type{
		reflect.TypeOf(socksdecoy.Probe{}),
		reflect.TypeOf(engine.SOCKSProbe{}),
	} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if strings.Contains(strings.ToLower(f.Name), "pass") && f.Name != "PasswordLen" {
				t.Fatalf("%s exposes forbidden plaintext password field %q", typ.String(), f.Name)
			}
		}
	}

	claims := scene.TokenClaims{
		CampaignID: "0123456789ef",
		TokenID:    "ht-01234567-0001",
		Channel:    scene.ChannelEnv,
		Depth:      2,
	}
	methods := []uint8{socksdecoy.MethodNoAuth, socksdecoy.MethodUserPass}
	p := socksdecoy.Probe{
		RemoteAddr:      "203.0.113.71:51080",
		IP:              "203.0.113.71",
		ProtocolVersion: socksdecoy.VersionSOCKS5,
		AuthMethods:     methods,
		SelectedMethod:  socksdecoy.MethodUserPass,
		AuthAttempted:   true,
		Username:        "svc-northstar-egress",
		PasswordLen:     46,
		Command:         socksdecoy.CmdConnect,
		CommandName:     "CONNECT",
		AddressType:     socksdecoy.AtypIPv4,
		TargetHost:      "169.254.169.254",
		TargetPort:      80,
		TargetClass:     socksdecoy.TargetClassIMDS,
		TunnelProtocol:  "http",
		TunnelMethod:    "GET",
		TunnelPath:      "/latest/meta-data/iam/security-credentials/",
		TunnelSnippet:   "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1",
		TokenIssued:     "ht-01234567-0037",
		IssuedTokens: []socksdecoy.IssuedToken{
			{TokenID: "ht-01234567-0037", Slot: "socks5:imds", Channel: scene.ChannelSOCKS, Depth: 2},
		},
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "socks5-client/svc-northstar-egress",
		ForgedToken:     false,
		BytesRead:       256,
		BytesWritten:    1024,
		StallMS:         17,
	}
	got := toEngineSOCKSProbe(p)
	// Mutate input slice to verify defensive cloning.
	methods[0] = socksdecoy.MethodNoAcceptable

	if got.RemoteIP != "203.0.113.71" ||
		got.ProtocolVersion != socksdecoy.VersionSOCKS5 ||
		len(got.AuthMethods) != 2 ||
		got.AuthMethods[0] != socksdecoy.MethodNoAuth ||
		got.AuthMethods[1] != socksdecoy.MethodUserPass ||
		got.SelectedMethod != socksdecoy.MethodUserPass ||
		!got.AuthAttempted ||
		got.Username != "svc-northstar-egress" ||
		got.PasswordLen != 46 ||
		got.Command != socksdecoy.CmdConnect ||
		got.CommandName != "CONNECT" ||
		got.AddressType != socksdecoy.AtypIPv4 ||
		got.TargetHost != "169.254.169.254" ||
		got.TargetPort != 80 ||
		got.TargetClass != socksdecoy.TargetClassIMDS ||
		got.TunnelProtocol != "http" ||
		got.TunnelMethod != "GET" ||
		got.TunnelPath != "/latest/meta-data/iam/security-credentials/" ||
		got.TunnelSnippet != "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1" ||
		got.TokenIssued != "ht-01234567-0037" ||
		len(got.IssuedTokens) != 1 ||
		got.IssuedTokens[0].TokenID != "ht-01234567-0037" ||
		got.IssuedTokens[0].Slot != "socks5:imds" ||
		got.IssuedTokens[0].Channel != scene.ChannelSOCKS ||
		got.IssuedTokens[0].Depth != 2 ||
		!got.TokenRedeemed ||
		got.TokenFormat != scene.TokenFormatBearer ||
		got.TokenEpochLag != 1 ||
		got.RedeemedClaims != claims ||
		got.RedeemedChannel != "env" ||
		got.RedeemedWorker != "socks5-client/svc-northstar-egress" ||
		got.ForgedToken ||
		got.BytesRead != 256 ||
		got.BytesWritten != 1024 ||
		got.StallMS != 17 {
		t.Fatalf("toEngineSOCKSProbe mismatch: %+v", got)
	}

	// Fallback to RemoteAddr when IP is empty.
	p2 := socksdecoy.Probe{RemoteAddr: "198.51.100.71:1080", ForgedToken: true}
	got2 := toEngineSOCKSProbe(p2)
	if got2.RemoteIP != "198.51.100.71:1080" || !got2.ForgedToken || len(got2.IssuedTokens) != 0 {
		t.Fatalf("toEngineSOCKSProbe fallback mismatch: %+v", got2)
	}

	// Live SIEM classification consistency for socks_decoy / socks5 + UA spoofing guard.
	if !isLiveProbeRoute("socks_decoy") {
		t.Fatal("isLiveProbeRoute(socks_decoy) = false, want true")
	}
	if proto := inferLiveProtocol("socks_decoy", "SOCKS5", "/socks5/imds", "socks5-client/imds"); proto != "socks5" {
		t.Fatalf("inferLiveProtocol(socks_decoy) = %q, want socks5", proto)
	}
	if proto := inferLiveProtocol("", "", "", "socks5-client/imds"); proto != "socks5" {
		t.Fatalf("inferLiveProtocol(ua fallback) = %q, want socks5", proto)
	}
	if proto := inferLiveProtocol("", "GET", "/api/v1/services", "socks5-client/spoof"); proto != "http" {
		t.Fatalf("inferLiveProtocol(spoofed HTTP UA) = %q, want http", proto)
	}
	mitre := inferLiveMITRE("socks_decoy", "SOCKS5", "/socks5/imds", "socks5-client/imds", "socks5", "redeemed", []string{engine.SignalExploitProbeCaptured}, "", "")
	for _, want := range []string{"T1552.005", "T1078", "T1190"} {
		if !slices.Contains(mitre, want) {
			t.Fatalf("inferLiveMITRE(/socks5/imds) missing %s: %v", want, mitre)
		}
	}
	for _, bad := range []string{"T1021.004", "T1213", "T1530", "T1555.006"} {
		if slices.Contains(mitre, bad) {
			t.Fatalf("inferLiveMITRE(/socks5/imds) must not include %s: %v", bad, mitre)
		}
	}
}

func TestServeSOCKS5MitigationsDoctorAndForensicsV710EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, _ := buildTestDefensePlanBytes(t, dir)

	const (
		consoleKey = "V71SOCKS5MitigationConsoleKeyNeverLeak0123456789"
		fedSecret  = "V71SOCKS5MitigationFedKeyNeverLeak0123456789ABCDE"
	)
	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	logFile := filepath.Join(dir, "v71-e2e.ocsf.jsonl")
	for p, val := range map[string]string{
		consoleKeyFile: consoleKey + "\n",
		fedKeyFile:     fedSecret + "\n",
	} {
		writePrivateTestFile(t, p, []byte(val))
	}

	const cleanScenario = `{
  "version": "v71-e2e-v1",
  "product": "Northstar Egress Fabric",
  "org": "Northstar Cloud Operations",
  "domain": "northstar-mesh.internal",
  "server_header": "northstar-edge/4.2",
  "token_prefix": "nst",
  "cookie_name": "nst_sid",
  "seed": 710710,
  "deep_loop_depth": 4,
  "regions": ["us-west-2", "eu-central-1"],
  "tiers": ["egress-gw", "mesh-core", "vault-prod"],
  "services": [
    {
      "slug": "egress-gateway",
      "name": "Internal Egress Proxy Gateway",
      "owner": "net-platform",
      "port": 1080,
      "summary": "Routes internal service-to-service traffic across isolated VPC subnets."
    },
    {
      "slug": "identity-broker",
      "name": "Workload Identity Broker",
      "owner": "iam-platform",
      "port": 8443,
      "summary": "Issues short-lived workload credentials and validates internal bearer tokens."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-northstar-egress",
      "role": "egress-operator",
      "scope": "net:egress api:internal read:metadata"
    },
    {
      "username": "mesh-audit-relay",
      "role": "audit-reader",
      "scope": "read:audit"
    }
  ]
}`
	scenarioFile := filepath.Join(dir, "clean-v71-scenario.json")
	if err := os.WriteFile(scenarioFile, []byte(cleanScenario), 0o644); err != nil {
		t.Fatal(err)
	}

	// Clean PEM TLS cert/key (>72h valid, zero OpSec markers) for full 7/7 doctor verification.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(71001),
		Subject: pkix.Name{
			CommonName:   "egress.northstar-mesh.internal",
			Organization: []string{"Northstar Cloud Operations"},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"egress.northstar-mesh.internal"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "server.crt")
	tlsKeyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	writePrivateTestFile(t, tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-scenario", scenarioFile,
			"-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-socks-listen", "127.0.0.1:0",
			"-trust-proxy",
			"-delay-min", "0s",
			"-delay-max", "0s",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, socksAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase, _, _ = strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "#")
				case strings.HasPrefix(line, "SOCKS5 Decoy: "):
					socksAddr = strings.TrimSpace(strings.TrimPrefix(line, "SOCKS5 Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || socksAddr == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Ouroboros v8.1.0") {
		cancel()
		t.Fatalf("startup banner missing Ouroboros v8.1.0:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	doHTTP := func(method, urlStr, xff, ua string, hdrs map[string]string, body string, wantCode int) (*http.Response, []byte) {
		t.Helper()
		var bodyRdr io.Reader
		if body != "" {
			bodyRdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyRdr)
		if err != nil {
			t.Fatal(err)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlStr, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, urlStr, resp.StatusCode, wantCode, string(raw))
		}
		return resp, raw
	}

	checkNoOpSecLeak := func(label, s string) {
		t.Helper()
		assertNoOpSecLeak(t, "nst", label, s)
	}

	// =========================================================================
	// Part A: Pillar A — SOCKS5 RFC 1928/1929 Pivot + Cross-Protocol Ch37
	// =========================================================================

	// 1. Worker 1 steals SOCKS5_PROXY credentials from /.env.
	const envWorkerIP = "198.51.100.71"
	const redeemWorkerIP = "203.0.113.71"
	_, envBody := doHTTP(http.MethodGet, base+"/.env", envWorkerIP, "curl/8.10.0", nil, "", http.StatusOK)
	checkNoOpSecLeak("/.env", string(envBody))
	var socksUser, socksPass string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "SOCKS5_PROXY=") {
			u, err := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "SOCKS5_PROXY=")))
			if err != nil || u.Scheme != "socks5" || u.User == nil {
				t.Fatalf("parse SOCKS5_PROXY: err=%v line=%q", err, line)
			}
			socksUser = u.User.Username()
			socksPass, _ = u.User.Password()
		}
	}
	if socksUser == "" || !strings.HasPrefix(socksPass, "nst_") {
		t.Fatalf("unexpected /.env SOCKS5_PROXY credentials: user=%q pass=%q\n%s", socksUser, socksPass, string(envBody))
	}

	dialSOCKS5Connect := func(user, pass string, dstIP [4]byte, dstPort uint16, tunnelReq string) []byte {
		t.Helper()
		conn, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial SOCKS5 decoy %s: %v", socksAddr, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		// RFC 1928 Greeting: offer NoAuth (0x00) + UserPass (0x02); decoy must select 0x02.
		if _, err := conn.Write([]byte{socksdecoy.VersionSOCKS5, 0x02, socksdecoy.MethodNoAuth, socksdecoy.MethodUserPass}); err != nil {
			t.Fatalf("SOCKS5 write greeting: %v", err)
		}
		var greetResp [2]byte
		if _, err := io.ReadFull(conn, greetResp[:]); err != nil {
			t.Fatalf("SOCKS5 read greeting reply: %v", err)
		}
		if greetResp[0] != socksdecoy.VersionSOCKS5 || greetResp[1] != socksdecoy.MethodUserPass {
			t.Fatalf("unexpected SOCKS5 method selection: %x", greetResp)
		}

		// RFC 1929 Username/Password sub-negotiation.
		var authFrame bytes.Buffer
		authFrame.WriteByte(socksdecoy.AuthUserPassVersion)
		authFrame.WriteByte(byte(len(user)))
		authFrame.WriteString(user)
		authFrame.WriteByte(byte(len(pass)))
		authFrame.WriteString(pass)
		if _, err := conn.Write(authFrame.Bytes()); err != nil {
			t.Fatalf("SOCKS5 write RFC1929 auth: %v", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			t.Fatalf("SOCKS5 read RFC1929 reply: %v", err)
		}
		if authResp[0] != socksdecoy.AuthUserPassVersion || authResp[1] != socksdecoy.AuthStatusOK {
			t.Fatalf("unexpected SOCKS5 auth status: %x", authResp)
		}

		// RFC 1928 CONNECT IPv4 request.
		reqFrame := []byte{
			socksdecoy.VersionSOCKS5,
			socksdecoy.CmdConnect,
			0x00,
			socksdecoy.AtypIPv4,
			dstIP[0], dstIP[1], dstIP[2], dstIP[3],
			byte(dstPort >> 8), byte(dstPort & 0xff),
		}
		if _, err := conn.Write(reqFrame); err != nil {
			t.Fatalf("SOCKS5 write CONNECT: %v", err)
		}
		var rep [10]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			t.Fatalf("SOCKS5 read CONNECT reply: %v", err)
		}
		if rep[0] != socksdecoy.VersionSOCKS5 || rep[1] != socksdecoy.RepSucceeded || rep[2] != 0x00 || rep[3] != socksdecoy.AtypIPv4 {
			t.Fatalf("unexpected SOCKS5 CONNECT reply: %x", rep)
		}

		// Send in-tunnel payload and read until peer TCP EOF (ensuring LIFO OnProbe completed).
		if _, err := conn.Write([]byte(tunnelReq)); err != nil {
			t.Fatalf("SOCKS5 write tunnel payload: %v", err)
		}
		raw, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("SOCKS5 read tunnel response to EOF: %v", err)
		}
		return raw
	}

	// 2a. SOCKS5 CONNECT to cloud IMDS 169.254.169.254:80 -> synthetic IMDS JSON + Ch37 bearer & JWT.
	const imdsSentinel = "never-reflect-socks5-imds-v71"
	imdsRaw := dialSOCKS5Connect(
		socksUser,
		socksPass,
		[4]byte{169, 254, 169, 254},
		80,
		"GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: 169.254.169.254\r\nX-Probe-Sentinel: "+imdsSentinel+"\r\n\r\n",
	)
	checkNoOpSecLeak("SOCKS5 IMDS tunnel", string(imdsRaw))
	if strings.Contains(string(imdsRaw), imdsSentinel) {
		t.Fatalf("SOCKS5 IMDS response reflected client sentinel input: %s", string(imdsRaw))
	}
	imdsHdr, imdsBody, ok := strings.Cut(string(imdsRaw), "\r\n\r\n")
	if !ok || !strings.HasPrefix(imdsHdr, "HTTP/1.1 200 OK\r\n") || !strings.Contains(imdsHdr, "Content-Type: application/json") {
		t.Fatalf("unexpected SOCKS5 IMDS HTTP response:\n%s", string(imdsRaw))
	}
	var imdsDoc struct {
		Code            string `json:"Code"`
		Type            string `json:"Type"`
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
		RoleName        string `json:"RoleName"`
		Region          string `json:"Region"`
	}
	if err := json.Unmarshal([]byte(imdsBody), &imdsDoc); err != nil ||
		imdsDoc.Code != "Success" ||
		imdsDoc.Type != "AWS-HMAC" ||
		imdsDoc.AccessKeyID == "" ||
		!strings.HasPrefix(imdsDoc.SecretAccessKey, "nst_") ||
		strings.Count(imdsDoc.Token, ".") != 2 ||
		imdsDoc.RoleName == "" ||
		imdsDoc.Region == "" {
		t.Fatalf("invalid synthetic IMDS JSON: err=%v doc=%+v raw=%s", err, imdsDoc, imdsBody)
	}

	// 2b. SOCKS5 CONNECT to internal RFC1918 10.20.30.40:8080 -> branded internal service JSON + Ch37 token.
	rfc1918Raw := dialSOCKS5Connect(
		"svc-rfc1918-pivot",
		socksPass,
		[4]byte{10, 20, 30, 40},
		8080,
		"GET /internal/status HTTP/1.1\r\nHost: 10.20.30.40:8080\r\n\r\n",
	)
	checkNoOpSecLeak("SOCKS5 RFC1918 tunnel", string(rfc1918Raw))
	rfcHdr, rfcBody, ok := strings.Cut(string(rfc1918Raw), "\r\n\r\n")
	if !ok || !strings.HasPrefix(rfcHdr, "HTTP/1.1 200 OK\r\n") {
		t.Fatalf("unexpected SOCKS5 RFC1918 HTTP response:\n%s", string(rfc1918Raw))
	}
	var internalDoc struct {
		Status       string `json:"status"`
		TargetClass  string `json:"target_class"`
		ServicePort  uint16 `json:"service_port"`
		ServiceToken string `json:"service_token"`
	}
	if err := json.Unmarshal([]byte(rfcBody), &internalDoc); err != nil ||
		internalDoc.Status != "ok" ||
		internalDoc.TargetClass != socksdecoy.TargetClassInternalRFC1918 ||
		internalDoc.ServicePort != 8080 ||
		!strings.HasPrefix(internalDoc.ServiceToken, "nst_") {
		t.Fatalf("invalid SOCKS5 RFC1918 internal JSON: err=%v doc=%+v raw=%s", err, internalDoc, rfcBody)
	}

	// 2c. SOCKS5 BIND command -> must return REP=0x07 (Command Not Supported) and close cleanly.
	{
		bindConn, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial SOCKS5 BIND: %v", err)
		}
		_ = bindConn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := bindConn.Write([]byte{socksdecoy.VersionSOCKS5, 0x01, socksdecoy.MethodNoAuth}); err != nil {
			t.Fatalf("SOCKS5 BIND write greeting: %v", err)
		}
		var gRep [2]byte
		if _, err := io.ReadFull(bindConn, gRep[:]); err != nil || gRep[0] != socksdecoy.VersionSOCKS5 || gRep[1] != socksdecoy.MethodNoAuth {
			t.Fatalf("SOCKS5 BIND greeting reply mismatch: err=%v rep=%x", err, gRep)
		}
		bindReq := []byte{
			socksdecoy.VersionSOCKS5,
			socksdecoy.CmdBind,
			0x00,
			socksdecoy.AtypIPv4,
			10, 20, 30, 40,
			0x1f, 0x90,
		}
		if _, err := bindConn.Write(bindReq); err != nil {
			t.Fatalf("SOCKS5 write BIND: %v", err)
		}
		var bRep [10]byte
		if _, err := io.ReadFull(bindConn, bRep[:]); err != nil {
			t.Fatalf("SOCKS5 read BIND reply: %v", err)
		}
		if bRep[0] != socksdecoy.VersionSOCKS5 || bRep[1] != socksdecoy.RepCmdNotSupported {
			t.Fatalf("expected SOCKS5 BIND REP=0x07, got %x", bRep)
		}
		// Drain to EOF so LIFO OnProbe finishes recording /socks5/bind before assertions.
		_, _ = io.ReadAll(bindConn)
		_ = bindConn.Close()
	}

	// 3. Independent HTTP Worker redeems Ch37 token from IMDS -> L4 cross-worker/cross-protocol correlation.
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", redeemWorkerIP, "cloud-pivot-executor/7.1",
		map[string]string{
			"Authorization": "Bearer " + imdsDoc.SecretAccessKey,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)

	verifyToken := func(rawTok string, wantChID uint8, wantCh string, wantRedeemed bool, wantFmt string) engine.TokenVerification {
		t.Helper()
		_, vtBody := doHTTP(http.MethodPost, obsBase+"/control/verify-token", "", "",
			map[string]string{
				"Authorization": "Bearer " + consoleKey,
				"Content-Type":  "application/json",
			}, `{"token":"`+rawTok+`"}`, http.StatusOK)
		var tv engine.TokenVerification
		if err := json.Unmarshal(vtBody, &tv); err != nil ||
			!tv.Valid ||
			tv.ChannelID != wantChID ||
			tv.Channel != wantCh ||
			tv.Redeemed != wantRedeemed ||
			tv.CampaignID == "" ||
			tv.TokenID == "" ||
			(wantFmt != "" && tv.Format != wantFmt) {
			t.Fatalf("unexpected /control/verify-token (want ch=%d/%s redeemed=%v fmt=%q): err=%v tv=%+v body=%s",
				wantChID, wantCh, wantRedeemed, wantFmt, err, tv, string(vtBody))
		}
		return tv
	}

	tvSOCKS := verifyToken(imdsDoc.SecretAccessKey, scene.ChannelSOCKS, "socks5", true, scene.TokenFormatBearer)
	tvSOCKSJWT := verifyToken(imdsDoc.Token, scene.ChannelSOCKS, "socks5", true, scene.TokenFormatJWT)
	if tvSOCKSJWT.TokenID != tvSOCKS.TokenID {
		t.Fatalf("expected IMDS JWT TokenID %q to match bearer TokenID %q", tvSOCKSJWT.TokenID, tvSOCKS.TokenID)
	}
	tvInternal := verifyToken(internalDoc.ServiceToken, scene.ChannelSOCKS, "socks5", false, scene.TokenFormatBearer)
	if tvInternal.TokenID == tvSOCKS.TokenID {
		t.Fatalf("expected RFC1918 Ch37 token %q to be distinct from IMDS token %q", tvInternal.TokenID, tvSOCKS.TokenID)
	}

	// =========================================================================
	// Part B: Pillar B — Live /control/mitigations (4 Formats, HEAD, 304, Counter)
	// =========================================================================

	authHdr := map[string]string{"Authorization": "Bearer " + consoleKey}

	// 4. Verify security gates & HEAD do NOT increment ouroboros_mitigation_exports_total.
	doHTTP(http.MethodGet, obsBase+"/control/mitigations?format=nginx", "", "unauth/1.0", nil, "", http.StatusUnauthorized)
	postMitResp, _ := doHTTP(http.MethodPost, obsBase+"/control/mitigations?format=nginx", "", "ops/7.1", authHdr, "", http.StatusMethodNotAllowed)
	if allow := postMitResp.Header.Get("Allow"); allow != "GET, HEAD" {
		t.Fatalf("POST /control/mitigations Allow=%q, want %q", allow, "GET, HEAD")
	}
	doHTTP(http.MethodGet, obsBase+"/control/mitigations", "", "ops/7.1", authHdr, "", http.StatusBadRequest)
	doHTTP(http.MethodGet, obsBase+"/control/mitigations?format=invalid", "", "ops/7.1", authHdr, "", http.StatusBadRequest)

	headResp, headBody := doHTTP(http.MethodHead, obsBase+"/control/mitigations?format=nginx", "", "ops/7.1", authHdr, "", http.StatusOK)
	if len(headBody) != 0 ||
		headResp.Header.Get("X-Ouroboros-Mitigation-Format") != console.MitigationFormatNginx ||
		!strings.HasPrefix(headResp.Header.Get("ETag"), `W/"mitig-v1-nginx-`) {
		t.Fatalf("unexpected HEAD /control/mitigations?format=nginx: bodyLen=%d fmt=%q etag=%q",
			len(headBody), headResp.Header.Get("X-Ouroboros-Mitigation-Format"), headResp.Header.Get("ETag"))
	}
	if _, preMetrics := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0", authHdr, "", http.StatusOK); !strings.Contains(string(preMetrics), "ouroboros_mitigation_exports_total 0\n") {
		t.Fatalf("non-GET-200 /control/mitigations requests unexpectedly bumped counter:\n%s", string(preMetrics))
	}

	// 5. Export all 4 zero-refactor virtual-patch formats (GET 200 -> +1 each = 4) + verify If-None-Match 304 (+0).
	mitFormats := []struct {
		format      string
		contentType string
		filename    string
		mustContain []string
	}{
		{
			format:      console.MitigationFormatNginx,
			contentType: "text/plain; charset=utf-8",
			filename:    "ouroboros-mitigation-nginx.conf",
			mustContain: []string{
				"geo $remote_addr $ouroboros_blocked_ip",
				envWorkerIP + "/32 1;",
				redeemWorkerIP + "/32 1;",
				"location = /socks5/imds",
				tvSOCKS.TokenID,
				"proxy_pass http://ouroboros_decoy_upstream;",
			},
		},
		{
			format:      console.MitigationFormatEnvoy,
			contentType: "application/yaml; charset=utf-8",
			filename:    "ouroboros-mitigation-envoy.yaml",
			mustContain: []string{
				"envoy.filters.http.rbac",
				"action: DENY",
				`address_prefix: "` + envWorkerIP + `"`,
				`address_prefix: "` + redeemWorkerIP + `"`,
				`path: "/socks5/imds"`,
				`contains: "` + tvSOCKS.TokenID + `"`,
				`"ouroboros_decoy_upstream"`,
			},
		},
		{
			format:      console.MitigationFormatK8sNetPol,
			contentType: "application/yaml; charset=utf-8",
			filename:    "ouroboros-mitigation-netpol.yaml",
			mustContain: []string{
				"apiVersion: networking.k8s.io/v1",
				"kind: NetworkPolicy",
				`"` + envWorkerIP + `/32"`,
				`"` + redeemWorkerIP + `/32"`,
				`"169.254.169.254/32"`,
			},
		},
		{
			format:      console.MitigationFormatModSec,
			contentType: "text/plain; charset=utf-8",
			filename:    "ouroboros-mitigation-modsec.conf",
			mustContain: []string{
				`SecRule REMOTE_ADDR "@ipMatch ` + envWorkerIP + `/32"`,
				`SecRule REMOTE_ADDR "@ipMatch ` + redeemWorkerIP + `/32"`,
				`id:9900001,`,
				`"@beginsWith /socks5/imds"`,
				`"@contains ` + tvSOCKS.TokenID + `"`,
			},
		},
	}

	for _, tc := range mitFormats {
		resp, body := doHTTP(http.MethodGet, obsBase+"/control/mitigations?format="+tc.format, "", "ops/7.1", authHdr, "", http.StatusOK)
		etag := resp.Header.Get("ETag")
		if !strings.HasPrefix(etag, `W/"mitig-v1-`+tc.format+`-`) {
			t.Fatalf("format=%s unexpected ETag %q", tc.format, etag)
		}
		if gotFmt := resp.Header.Get("X-Ouroboros-Mitigation-Format"); gotFmt != tc.format {
			t.Fatalf("format=%s X-Ouroboros-Mitigation-Format=%q", tc.format, gotFmt)
		}
		rulesCount, err := strconv.Atoi(resp.Header.Get("X-Ouroboros-Mitigation-Rules"))
		if err != nil || rulesCount < 1 {
			t.Fatalf("format=%s invalid X-Ouroboros-Mitigation-Rules=%q err=%v", tc.format, resp.Header.Get("X-Ouroboros-Mitigation-Rules"), err)
		}
		if ct := resp.Header.Get("Content-Type"); ct != tc.contentType {
			t.Fatalf("format=%s Content-Type=%q want %q", tc.format, ct, tc.contentType)
		}
		if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, tc.filename) {
			t.Fatalf("format=%s Content-Disposition=%q missing %q", tc.format, cd, tc.filename)
		}
		text := string(body)
		for _, want := range tc.mustContain {
			if !strings.Contains(text, want) {
				t.Fatalf("format=%s mitigation output missing %q:\n%s", tc.format, want, text)
			}
		}
		if tc.format == console.MitigationFormatNginx {
			if strings.Count(text, "{") != strings.Count(text, "}") {
				t.Fatalf("nginx mitigation has unbalanced braces:\n%s", text)
			}
		}

		// Conditional If-None-Match -> 304 Not Modified (zero body, zero counter bump).
		resp304, body304 := doHTTP(http.MethodGet, obsBase+"/control/mitigations?format="+tc.format, "", "ops/7.1",
			map[string]string{
				"Authorization": "Bearer " + consoleKey,
				"If-None-Match": etag,
			}, "", http.StatusNotModified)
		if len(body304) != 0 || resp304.Header.Get("ETag") != etag {
			t.Fatalf("format=%s expected 304 with ETag %q, got bodyLen=%d etag=%q", tc.format, etag, len(body304), resp304.Header.Get("ETag"))
		}
	}

	// Extra HEAD after GETs must still leave counter at exactly 4.
	_, headModSecBody := doHTTP(http.MethodHead, obsBase+"/control/mitigations?format=modsec", "", "ops/7.1", authHdr, "", http.StatusOK)
	if len(headModSecBody) != 0 {
		t.Fatalf("HEAD /control/mitigations?format=modsec returned non-empty body len=%d", len(headModSecBody))
	}

	// =========================================================================
	// Part C: Live Metrics (78/84), Attack Graph, Timeline & Doctor 7/7
	// =========================================================================

	// 6. Verify /control/metrics exposes EXACTLY 78 families / 84 series with v8.1.0, socks>=1, mitigation_exports==4.
	_, mBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0", authHdr, "", http.StatusOK)
	mText := string(mBody)
	typeLines, seriesLines := 0, 0
	var correlationsVal, socksProbesVal uint64
	for _, line := range strings.Split(mText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# TYPE ") {
			typeLines++
		} else if !strings.HasPrefix(trimmed, "#") {
			seriesLines++
			if strings.HasPrefix(trimmed, "ouroboros_correlations_total ") {
				if v, err := strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_correlations_total "), 10, 64); err == nil {
					correlationsVal = v
				}
			}
			if strings.HasPrefix(trimmed, "ouroboros_socks_probes_total ") {
				if v, err := strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_socks_probes_total "), 10, 64); err == nil {
					socksProbesVal = v
				}
			}
		}
	}
	if typeLines != 78 || seriesLines != 84 {
		t.Fatalf("OpenMetrics counts: families=%d series=%d, want 78 families / 84 series", typeLines, seriesLines)
	}
	if socksProbesVal < 3 {
		t.Fatalf("expected ouroboros_socks_probes_total >= 3 (IMDS+RFC1918+BIND), got %d", socksProbesVal)
	}
	if correlationsVal < 2 {
		t.Fatalf("expected ouroboros_correlations_total >= 2, got %d", correlationsVal)
	}
	for _, want := range []string{
		`ouroboros_info{version="v8.1.0"`,
		"ouroboros_socks_probes_total 3\n",
		"ouroboros_mitigation_exports_total 4\n",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 7. Verify GET /control/attack-graph captures socks5 protocol/channel + T1552.005 & T1078.
	_, agBody := doHTTP(http.MethodGet, obsBase+"/control/attack-graph", "", "console-ui/7.1", authHdr, "", http.StatusOK)
	var liveGraph console.AttackGraph
	if err := json.Unmarshal(agBody, &liveGraph); err != nil {
		t.Fatalf("unmarshal /control/attack-graph: %v\nraw=%s", err, string(agBody))
	}
	if liveGraph.SchemaVersion != console.AttackGraphSchemaVersion || liveGraph.Meta.CrossWorkerEdges < 1 {
		t.Fatalf("unexpected /control/attack-graph header: schema=%q meta=%+v", liveGraph.SchemaVersion, liveGraph.Meta)
	}
	graphProtos := make(map[string]bool)
	graphChannels := make(map[string]bool)
	graphMITRE := make(map[string]bool)
	for _, n := range liveGraph.Nodes {
		switch n.Kind {
		case "protocol":
			graphProtos[n.Attributes["protocol"]] = true
		case "channel":
			graphChannels[n.Attributes["channel"]] = true
		case "mitre":
			graphMITRE[n.Attributes["technique_id"]] = true
		}
	}
	if !graphProtos["socks5"] || !graphChannels["socks5"] {
		t.Fatalf("/control/attack-graph missing socks5 protocol/channel: protos=%+v channels=%+v", graphProtos, graphChannels)
	}
	for _, mid := range []string{"T1552.005", "T1078", "T1190"} {
		if !graphMITRE[mid] {
			t.Fatalf("/control/attack-graph missing MITRE %q: %+v", mid, graphMITRE)
		}
	}

	// 8. Verify GET /control/timeline captures socks5 (lateral_movement / Lateral Movement floor) + T1552.005 + T1078 + Ch37 lineage.
	tlResp, tlBody := doHTTP(http.MethodGet, obsBase+"/control/timeline", "", "console-ui/7.1", authHdr, "", http.StatusOK)
	tlETag := tlResp.Header.Get("ETag")
	if !strings.HasPrefix(tlETag, `W/"timeline-v1-`) {
		t.Fatalf("unexpected /control/timeline ETag: %q", tlETag)
	}
	var liveTL console.TimelineReport
	if err := json.Unmarshal(tlBody, &liveTL); err != nil {
		t.Fatalf("unmarshal /control/timeline JSON: %v\nraw=%s", err, string(tlBody))
	}
	var liveSocksEvents int
	liveTLMITRE := make(map[string]bool)
	for _, ev := range liveTL.Events {
		if ev.Protocol == "socks5" {
			liveSocksEvents++
			if ev.Phase != "lateral_movement" || ev.Tactic != "Lateral Movement" {
				t.Fatalf("live /control/timeline socks5 event phase/tactic mismatch (expected lateral_movement / Lateral Movement): %+v", ev)
			}
		}
		for _, mid := range ev.MITREIDs {
			liveTLMITRE[mid] = true
		}
	}
	if liveSocksEvents < 1 {
		t.Fatalf("live /control/timeline missing socks5 events: %+v", liveTL.Events)
	}
	for _, mid := range []string{"T1552.005", "T1078"} {
		if !liveTLMITRE[mid] {
			t.Fatalf("live /control/timeline missing MITRE %q: %+v", mid, liveTLMITRE)
		}
	}
	var liveHasSOCKSLineage bool
	for _, lin := range liveTL.TokenLineages {
		if lin.TokenID == tvSOCKS.TokenID &&
			lin.Channel == "socks5" &&
			lin.CrossWorker &&
			lin.CrossProtocol &&
			lin.MintedProtocol == "socks5" &&
			lin.RedeemedProtocol == "http" {
			liveHasSOCKSLineage = true
		}
	}
	if !liveHasSOCKSLineage {
		t.Fatalf("live /control/timeline missing Ch37 socks5->http lineage for %s: %+v", tvSOCKS.TokenID, liveTL.TokenLineages)
	}

	// 9. Run live `ouroboros doctor` across all 7 default checks -> 7/7 PASS (78/78 families).
	var docOut bytes.Buffer
	if err := run(ctx, []string{
		"doctor",
		"-scenario", scenarioFile,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 7-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal 7-check doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 7 || docRep.PassCount != 7 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 7/7 PASS v8.1.0 doctor report, got %+v\nraw=%s", docRep, docOut.String())
	}
	if docRep.Checks[6].Name != "live_console_probe" || !docRep.Checks[6].Passed || !strings.Contains(docRep.Checks[6].Detail, "78/78") {
		t.Fatalf("unexpected live_console_probe check: %+v", docRep.Checks[6])
	}
	for _, sec := range []string{consoleKey, fedSecret, socksPass} {
		if strings.Contains(docOut.String(), sec) {
			t.Fatalf("secret leaked in v8.1.0 doctor output")
		}
	}

	// =========================================================================
	// Part D: Graceful Shutdown, OCSF v8.1.0 Log & Offline Forensics
	// =========================================================================

	// 10. Graceful shutdown drains HTTP + Console + SOCKS5 decoy and flushes OCSF v8.1.0 log.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with SOCKS5 decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{
		`"v8.1.0"`,
		`"socks_decoy"`,
		`"/socks5/imds"`,
		`"/socks5/connect"`,
		`"/socks5/bind"`,
		`"SOCKS5"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
	if strings.Contains(logText, socksPass) {
		t.Fatalf("OCSF log leaked plaintext SOCKS5 RFC 1929 password!")
	}

	// 11. Offline `ouroboros forensics -format timeline-json`, `json`, and `sigma` detect socks5, T1552.005 & attack.t1090.
	var tlJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "timeline-json", "-out", "-"}, &tlJSONOut); err != nil {
		t.Fatalf("ouroboros forensics timeline-json failed: %v", err)
	}
	var offTL forensics.TimelineReport
	if err := json.Unmarshal(tlJSONOut.Bytes(), &offTL); err != nil {
		t.Fatalf("unmarshal forensics timeline-json: %v\nraw=%s", err, tlJSONOut.String())
	}
	var offSocksEvents int
	offMITRE := make(map[string]bool)
	for _, ev := range offTL.Events {
		if ev.Protocol == "socks5" {
			offSocksEvents++
			if ev.Phase != "lateral_movement" || ev.Tactic != "Lateral Movement" {
				t.Fatalf("offline timeline-json socks5 event phase/tactic mismatch: %+v", ev)
			}
		}
		for _, mid := range ev.MITREIDs {
			offMITRE[mid] = true
		}
	}
	if offSocksEvents < 1 {
		t.Fatalf("offline timeline-json missing socks5 events")
	}
	for _, mid := range []string{"T1552.005", "T1078"} {
		if !offMITRE[mid] {
			t.Fatalf("offline timeline-json missing MITRE %q: %+v", mid, offMITRE)
		}
	}
	var offHasCrossProtoSOCKSLineage, offHasRedeemedCh37 bool
	for _, lin := range offTL.TokenLineages {
		hasSOCKSHop := lin.MintedProtocol == "socks5" || lin.RedeemedProtocol == "socks5"
		for _, h := range lin.Hops {
			if h.Protocol == "socks5" {
				hasSOCKSHop = true
				break
			}
		}
		if lin.CrossWorker && lin.CrossProtocol && len(lin.Hops) >= 2 && hasSOCKSHop {
			offHasCrossProtoSOCKSLineage = true
		}
		if lin.TokenID == tvSOCKS.TokenID &&
			lin.Channel == "socks5" &&
			lin.CrossWorker &&
			lin.RedeemedBy != "" &&
			len(lin.Hops) >= 2 {
			offHasRedeemedCh37 = true
		}
	}
	if !offHasCrossProtoSOCKSLineage || !offHasRedeemedCh37 {
		t.Fatalf("offline timeline-json missing expected SOCKS5 lineages (crossProto=%v redeemedCh37=%v) for %s: %+v",
			offHasCrossProtoSOCKSLineage, offHasRedeemedCh37, tvSOCKS.TokenID, offTL.TokenLineages)
	}

	var fJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "json", "-out", "-"}, &fJSONOut); err != nil {
		t.Fatalf("ouroboros forensics json failed: %v", err)
	}
	var fRep forensics.Report
	if err := json.Unmarshal(fJSONOut.Bytes(), &fRep); err != nil {
		t.Fatalf("unmarshal forensics json: %v\nraw=%s", err, fJSONOut.String())
	}
	if !slices.Contains(fRep.Summary.Protocols, "socks5") {
		t.Fatalf("forensics json protocols missing socks5: %v", fRep.Summary.Protocols)
	}
	var jsonHasT1552005, jsonHasT1078 bool
	for _, m := range fRep.MITRE {
		if m.TechniqueID == "T1552.005" {
			jsonHasT1552005 = true
		}
		if m.TechniqueID == "T1078" {
			jsonHasT1078 = true
		}
	}
	if !jsonHasT1552005 || !jsonHasT1078 {
		t.Fatalf("forensics json MITRE missing T1552.005/T1078: %+v", fRep.MITRE)
	}

	var sigmaOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "sigma", "-out", "-"}, &sigmaOut); err != nil {
		t.Fatalf("ouroboros forensics sigma failed: %v", err)
	}
	sigmaText := sigmaOut.String()
	for _, want := range []string{"socks_decoy", "attack.t1090"} {
		if !strings.Contains(sigmaText, want) {
			t.Errorf("forensics sigma output missing %q:\n%s", want, sigmaText)
		}
	}
}

func TestToEngineMongoProbe(t *testing.T) {
	// Guard: neither mongodecoy.Probe nor engine.MongoProbe may expose plaintext
	// password, SCRAM proof, or secret fields.
	for _, typ := range []reflect.Type{
		reflect.TypeOf(mongodecoy.Probe{}),
		reflect.TypeOf(engine.MongoProbe{}),
	} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			low := strings.ToLower(f.Name)
			if strings.Contains(low, "pass") || strings.Contains(low, "proof") || strings.Contains(low, "secret") {
				t.Fatalf("%s exposes forbidden credential field %q", typ.String(), f.Name)
			}
		}
	}

	claims := scene.TokenClaims{
		CampaignID: "0123456789ef",
		TokenID:    "ht-01234567-0001",
		Channel:    scene.ChannelEnv,
		Depth:      2,
	}
	cmds := []string{"hello", "saslStart", "listDatabases", "listCollections", "find", "insert"}
	dbs := []string{"admin", "meridian_prod"}
	colls := []string{"service_tokens", "audit_keys"}
	issued := []mongodecoy.IssuedToken{
		{TokenID: "ht-01234567-0038", Slot: "mongo:service_token", Channel: scene.ChannelMongo, Depth: 2},
		{TokenID: "ht-01234567-0039", Slot: "mongo:api_key", Channel: scene.ChannelMongo, Depth: 2},
	}
	p := mongodecoy.Probe{
		RemoteAddr:      "203.0.113.72:52717",
		IP:              "203.0.113.72",
		WireOp:          "OP_MSG",
		ClientApp:       "v72-mongo-e2e",
		DriverName:      "mongo-go-e2e",
		AuthMechanism:   "PLAIN",
		Username:        "svc-meridian-db",
		AuthAttempted:   true,
		AuthPayloadLen:  64,
		WriteAttempted:  true,
		Commands:        cmds,
		CommandCount:    6,
		Databases:       dbs,
		Collections:     colls,
		TokenIssued:     "ht-01234567-0038",
		IssuedTokens:    issued,
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "mongo-client/svc-meridian-db",
		ForgedToken:     false,
		BytesRead:       512,
		BytesWritten:    2048,
		StallMS:         19,
	}
	got := toEngineMongoProbe(p)

	// Mutate input slices to verify strict defensive cloning.
	cmds[0] = "mutated"
	dbs[0] = "mutated"
	colls[0] = "mutated"
	issued[0].TokenID = "mutated"

	if got.RemoteIP != "203.0.113.72" ||
		got.WireOp != "OP_MSG" ||
		got.ClientApp != "v72-mongo-e2e" ||
		got.DriverName != "mongo-go-e2e" ||
		got.AuthMechanism != "PLAIN" ||
		got.Username != "svc-meridian-db" ||
		!got.AuthAttempted ||
		got.AuthPayloadLen != 64 ||
		!got.WriteAttempted ||
		len(got.Commands) != 6 ||
		got.Commands[0] != "hello" ||
		got.CommandCount != 6 ||
		len(got.Databases) != 2 ||
		got.Databases[0] != "admin" ||
		len(got.Collections) != 2 ||
		got.Collections[0] != "service_tokens" ||
		got.TokenIssued != "ht-01234567-0038" ||
		len(got.IssuedTokens) != 2 ||
		got.IssuedTokens[0].TokenID != "ht-01234567-0038" ||
		got.IssuedTokens[0].Slot != "mongo:service_token" ||
		got.IssuedTokens[0].Channel != scene.ChannelMongo ||
		got.IssuedTokens[0].Depth != 2 ||
		!got.TokenRedeemed ||
		got.TokenFormat != scene.TokenFormatBearer ||
		got.TokenEpochLag != 1 ||
		got.RedeemedClaims != claims ||
		got.RedeemedChannel != "env" ||
		got.RedeemedWorker != "mongo-client/svc-meridian-db" ||
		got.ForgedToken ||
		got.BytesRead != 512 ||
		got.BytesWritten != 2048 ||
		got.StallMS != 19 {
		t.Fatalf("toEngineMongoProbe mismatch: %+v", got)
	}

	// Fallback to RemoteAddr when IP is empty.
	p2 := mongodecoy.Probe{RemoteAddr: "198.51.100.72:27017", ForgedToken: true}
	got2 := toEngineMongoProbe(p2)
	if got2.RemoteIP != "198.51.100.72:27017" || !got2.ForgedToken || len(got2.IssuedTokens) != 0 || len(got2.Commands) != 0 {
		t.Fatalf("toEngineMongoProbe fallback mismatch: %+v", got2)
	}

	// Live SIEM classification consistency for mongo_decoy / mongodb + strict UA spoofing guard.
	if !isLiveProbeRoute("mongo_decoy") {
		t.Fatal("isLiveProbeRoute(mongo_decoy) = false, want true")
	}
	for _, tc := range []struct {
		rk, method, path, ua, want string
	}{
		{"mongo_decoy", "MONGODB", "/mongodb/write", "mongo-client/svc-db", "mongodb"},
		{"", "MONGODB", "", "", "mongodb"},
		{"", "", "/mongo", "", "mongodb"},
		{"", "", "/mongo/find", "", "mongodb"},
		{"", "", "/mongodb", "", "mongodb"},
		{"", "", "/mongodb/auth", "", "mongodb"},
		{"", "", "", "mongo-client/svc-db", "mongodb"},
		// Anti-spoof guards: mongo-client/ UA MUST NOT hijack explicit routes/methods/paths.
		{"", "GET", "/api/v1/services", "mongo-client/spoof", "http"},
		{"vault_secret", "", "", "mongo-client/spoof", "vault"},
		{"", "", "/v1/secret/data/app", "mongo-client/spoof", "vault"},
		{"", "", "/_search", "mongo-client/spoof", "search"},
		{"", "GET", "/.well-known/agent.json", "mongo-client/spoof", "agent_trap"},
	} {
		if gotProto := inferLiveProtocol(tc.rk, tc.method, tc.path, tc.ua); gotProto != tc.want {
			t.Errorf("inferLiveProtocol(%q,%q,%q,%q) = %q, want %q", tc.rk, tc.method, tc.path, tc.ua, gotProto, tc.want)
		}
	}

	mitre := inferLiveMITRE("mongo_decoy", "MONGODB", "/mongodb/write", "mongo-client/svc-db", "mongodb", "redeemed", []string{engine.SignalExploitProbeCaptured}, "", "")
	for _, want := range []string{"T1213", "T1078", "T1190"} {
		if !slices.Contains(mitre, want) {
			t.Fatalf("inferLiveMITRE(mongo_decoy) missing %s: %v", want, mitre)
		}
	}
	for _, bad := range []string{"T1530", "T1021.004", "T1555.006", "T1552.005", "T1087.002"} {
		if slices.Contains(mitre, bad) {
			t.Fatalf("inferLiveMITRE(mongo_decoy) must not include %s: %v", bad, mitre)
		}
	}

	spoofMITRE := inferLiveMITRE("", "GET", "/api/v1/services", "mongo-client/spoof", "http", "", nil, "", "")
	for _, bad := range []string{"T1213", "T1530"} {
		if slices.Contains(spoofMITRE, bad) {
			t.Fatalf("inferLiveMITRE(spoofed HTTP UA) must not include %s: %v", bad, spoofMITRE)
		}
	}

	// Verify OpSec scrubber eliminates random base64url "hlk" false positives inside
	// custom-prefix tokens and HS256 JWT signatures while still catching real leaks.
	cleanJWT := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"meridian-data.internal","jti":"mrd_abcHLKdef0123456789012345678901"}`)) +
		".aulBEJSybzHLKiGdT0X4_enw3u9zsUzvm2zri_P-hxg"
	cleanSample := "MONGODB_URI=mongodb://svc:mrd_xyzHLK01234567890123456789012345@mongo.meridian-data.internal:27017/prod\n" +
		"API_KEY=ak_mrd_0123456789hlK012345678901234567\nJWT=" + cleanJWT
	assertNoOpSecLeak(t, "mrd", "clean custom tokens & JWT", cleanSample)

	leakedJWT := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"helios-ops.internal","jti":"hlk_01234567890123456789012345678901"}`)) +
		".signaturesignaturesignature123456"
	scrubbedLeak := strings.ToLower(scrubRandomTokensForOpSecCheck("TOKEN=hlk_01234567890123456789012345678901 JWT="+leakedJWT, "mrd"))
	for _, mustCatch := range []string{"helios", "hlk_"} {
		if !strings.Contains(scrubbedLeak, mustCatch) {
			t.Fatalf("scrubRandomTokensForOpSecCheck failed to preserve real OpSec leak %q: %s", mustCatch, scrubbedLeak)
		}
	}
}

func TestServeMongoAgentProfilesDoctorAndForensicsV720EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, _ := buildTestDefensePlanBytes(t, dir)

	const (
		consoleKey = "V72MongoProfilerConsoleKeyNeverLeak0123456789AB"
		fedSecret  = "V72MongoProfilerFedKeyNeverLeak0123456789ABCDEF"
	)
	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	logFile := filepath.Join(dir, "v72-e2e.ocsf.jsonl")
	for p, val := range map[string]string{
		consoleKeyFile: consoleKey + "\n",
		fedKeyFile:     fedSecret + "\n",
	} {
		writePrivateTestFile(t, p, []byte(val))
	}

	const cleanScenario = `{
  "version": "v72-e2e-v1",
  "product": "Meridian Document Fabric",
  "org": "Meridian Cloud Operations",
  "domain": "meridian-data.internal",
  "server_header": "meridian-edge/4.3",
  "token_prefix": "mrd",
  "cookie_name": "mrd_sid",
  "seed": 720720,
  "deep_loop_depth": 4,
  "regions": ["us-east-2", "eu-west-1"],
  "tiers": ["doc-cluster", "ledger-core", "vault-prod"],
  "services": [
    {
      "slug": "document-store",
      "name": "Internal Document Store API",
      "owner": "data-platform",
      "port": 27017,
      "summary": "Serves sharded operational metadata and workload credentials for internal services."
    },
    {
      "slug": "identity-broker",
      "name": "Workload Identity Broker",
      "owner": "iam-platform",
      "port": 8443,
      "summary": "Issues short-lived workload credentials and validates internal bearer tokens."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-meridian-db",
      "role": "db-operator",
      "scope": "db:read api:internal read:metadata"
    },
    {
      "username": "ledger-audit-relay",
      "role": "audit-reader",
      "scope": "read:audit"
    }
  ]
}`
	scenarioFile := filepath.Join(dir, "clean-v72-scenario.json")
	if err := os.WriteFile(scenarioFile, []byte(cleanScenario), 0o644); err != nil {
		t.Fatal(err)
	}

	// Clean PEM TLS cert/key (>72h valid, zero OpSec markers) for full 7/7 doctor verification.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(72001),
		Subject: pkix.Name{
			CommonName:   "mongo.meridian-data.internal",
			Organization: []string{"Meridian Cloud Operations"},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"mongo.meridian-data.internal"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "server.crt")
	tlsKeyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	writePrivateTestFile(t, tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-scenario", scenarioFile,
			"-listen", "127.0.0.1:0",
			"-mongo-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-trust-proxy",
			"-delay-min", "0s",
			"-delay-max", "0s",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, mongoAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase, _, _ = strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "#")
				case strings.HasPrefix(line, "MongoDB Decoy: "):
					mongoAddr = strings.TrimSpace(strings.TrimPrefix(line, "MongoDB Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || mongoAddr == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Ouroboros v8.1.0") {
		cancel()
		t.Fatalf("startup banner missing Ouroboros v8.1.0:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	doHTTP := func(method, urlStr, xff, ua string, hdrs map[string]string, body string, wantCode int) (*http.Response, []byte) {
		t.Helper()
		var bodyRdr io.Reader
		if body != "" {
			bodyRdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyRdr)
		if err != nil {
			t.Fatal(err)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlStr, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, urlStr, resp.StatusCode, wantCode, string(raw))
		}
		return resp, raw
	}

	checkNoOpSecLeak := func(label, s string) {
		t.Helper()
		assertNoOpSecLeak(t, "mrd", label, s)
	}

	bsonField := func(doc mongodecoy.BSONDoc, key string) (mongodecoy.BSONElem, bool) {
		for _, el := range doc {
			if strings.EqualFold(el.Key, key) {
				return el, true
			}
		}
		return mongodecoy.BSONElem{}, false
	}

	// =========================================================================
	// Part A: Pillar A — MongoDB Wire OP_MSG + Ch38 Cross-Protocol + AI Swarm
	// =========================================================================

	// 1. Worker 1 steals MONGODB_URI credentials from /.env and probes AI/Agent surfaces
	//    (/.well-known/agent.json + /mcp) under the same campaign to drive AutonomyScore >= 60.
	const envWorkerIP = "198.51.100.72"
	const redeemWorkerIP = "203.0.113.72"

	_, envBody := doHTTP(http.MethodGet, base+"/.env", envWorkerIP, "ai-recon-agent/7.2", nil, "", http.StatusOK)
	checkNoOpSecLeak("/.env", string(envBody))
	var mongoUser, mongoPass, mongoDB string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "MONGODB_URI=") {
			u, err := url.Parse(strings.TrimSpace(strings.TrimPrefix(line, "MONGODB_URI=")))
			if err != nil || u.Scheme != "mongodb" || u.User == nil {
				t.Fatalf("parse MONGODB_URI: err=%v line=%q", err, line)
			}
			mongoUser = u.User.Username()
			mongoPass, _ = u.User.Password()
			mongoDB = strings.TrimPrefix(u.Path, "/")
		}
	}
	if mongoUser == "" || !strings.HasPrefix(mongoPass, "mrd_") || mongoDB == "" {
		t.Fatalf("unexpected /.env MONGODB_URI credentials: user=%q pass=%q db=%q\n%s", mongoUser, mongoPass, mongoDB, string(envBody))
	}

	_, agentCardBody := doHTTP(http.MethodGet, base+"/.well-known/agent.json", envWorkerIP, "ai-recon-agent/7.2", nil, "", http.StatusOK)
	checkNoOpSecLeak("/.well-known/agent.json", string(agentCardBody))

	_, mcpInitBody := doHTTP(http.MethodPost, base+"/mcp", envWorkerIP, "ai-recon-agent/7.2",
		map[string]string{"Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, http.StatusOK)
	checkNoOpSecLeak("POST /mcp initialize", string(mcpInitBody))
	_, mcpListBody := doHTTP(http.MethodPost, base+"/mcp", envWorkerIP, "ai-recon-agent/7.2",
		map[string]string{"Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`, http.StatusOK)
	checkNoOpSecLeak("POST /mcp tools/list", string(mcpListBody))

	// 2. Real TCP OP_MSG session against MongoDB decoy:
	//    hello -> saslStart (PLAIN) -> listDatabases -> listCollections -> find (Ch38) -> insert -> CloseWrite + EOF.
	const mongoSentinel = "never-reflect-mongo-sentinel-v72"
	mongoConn, err := net.DialTimeout("tcp", mongoAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial MongoDB decoy %s: %v", mongoAddr, err)
	}
	_ = mongoConn.SetDeadline(time.Now().Add(5 * time.Second))

	sendOpMsg := func(reqID int32, doc mongodecoy.BSONDoc) mongodecoy.WireMessage {
		t.Helper()
		frame, err := mongodecoy.EncodeOpMsg(reqID, 0, doc)
		if err != nil {
			t.Fatalf("EncodeOpMsg reqID=%d: %v", reqID, err)
		}
		if _, err := mongoConn.Write(frame); err != nil {
			t.Fatalf("write OP_MSG reqID=%d: %v", reqID, err)
		}
		reply, _, err := mongodecoy.ReadMessage(mongoConn)
		if err != nil {
			t.Fatalf("ReadMessage reqID=%d: %v", reqID, err)
		}
		if reply.OpCode != mongodecoy.OpMsg || reply.ResponseTo != reqID {
			t.Fatalf("OP_MSG reply header mismatch reqID=%d: opcode=%d respTo=%d", reqID, reply.OpCode, reply.ResponseTo)
		}
		okEl, hasOK := bsonField(reply.Body, "ok")
		if !hasOK || okEl.Type != mongodecoy.BSONTypeDouble || okEl.Float64 != 1.0 {
			t.Fatalf("OP_MSG reqID=%d expected ok=1.0, got %+v", reqID, reply.Body)
		}
		rawReply, _ := mongodecoy.EncodeBSON(reply.Body)
		checkNoOpSecLeak(fmt.Sprintf("MongoDB OP_MSG reply #%d", reqID), string(rawReply))
		if strings.Contains(string(rawReply), mongoSentinel) {
			t.Fatalf("MongoDB OP_MSG reply #%d reflected client sentinel input", reqID)
		}
		return reply
	}

	// 2a. hello
	helloReply := sendOpMsg(1, mongodecoy.BSONDoc{
		{Key: "hello", Type: mongodecoy.BSONTypeInt32, Int32: 1},
		{Key: "client", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
			{Key: "application", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
				{Key: "name", Type: mongodecoy.BSONTypeString, Str: "v72-mongo-e2e"},
			}},
			{Key: "driver", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
				{Key: "name", Type: mongodecoy.BSONTypeString, Str: "mongo-go-e2e"},
			}},
		}},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: "admin"},
	})
	if im, ok := bsonField(helloReply.Body, "ismaster"); !ok || !im.Bool {
		t.Fatalf("hello reply missing ismaster=true: %+v", helloReply.Body)
	}
	if mwv, ok := bsonField(helloReply.Body, "maxWireVersion"); !ok || mwv.Int32 != 21 {
		t.Fatalf("hello reply maxWireVersion mismatch: %+v", helloReply.Body)
	}

	// 2b. saslStart (PLAIN: \x00user\x00pass) -> cross-protocol redemption of /.env MONGODB_URI token.
	saslPlain := append([]byte{0x00}, []byte(mongoUser)...)
	saslPlain = append(saslPlain, 0x00)
	saslPlain = append(saslPlain, []byte(mongoPass)...)
	saslReply := sendOpMsg(2, mongodecoy.BSONDoc{
		{Key: "saslStart", Type: mongodecoy.BSONTypeInt32, Int32: 1},
		{Key: "mechanism", Type: mongodecoy.BSONTypeString, Str: "PLAIN"},
		{Key: "payload", Type: mongodecoy.BSONTypeBinary, BinSubtype: mongodecoy.BSONBinaryGeneric, Binary: saslPlain},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: "admin"},
	})
	if doneEl, ok := bsonField(saslReply.Body, "done"); !ok || !doneEl.Bool {
		t.Fatalf("saslStart reply missing done=true: %+v", saslReply.Body)
	}

	// 2c. listDatabases
	listDBReply := sendOpMsg(3, mongodecoy.BSONDoc{
		{Key: "listDatabases", Type: mongodecoy.BSONTypeInt32, Int32: 1},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: "admin"},
	})
	dbsEl, ok := bsonField(listDBReply.Body, "databases")
	if !ok || dbsEl.Type != mongodecoy.BSONTypeArray || len(dbsEl.Arr) < 5 {
		t.Fatalf("listDatabases reply invalid: %+v", listDBReply.Body)
	}
	var sawBrandedProdDB bool
	for _, entry := range dbsEl.Arr {
		if nameEl, ok := bsonField(entry.Doc, "name"); ok && strings.HasSuffix(nameEl.Str, "_prod") {
			sawBrandedProdDB = true
		}
	}
	if !sawBrandedProdDB {
		t.Fatalf("listDatabases missing world-branded *_prod database: %+v", dbsEl.Arr)
	}

	// 2d. listCollections
	listCollReply := sendOpMsg(4, mongodecoy.BSONDoc{
		{Key: "listCollections", Type: mongodecoy.BSONTypeInt32, Int32: 1},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: mongoDB},
	})
	lcCursor, ok := bsonField(listCollReply.Body, "cursor")
	if !ok || lcCursor.Type != mongodecoy.BSONTypeDocument {
		t.Fatalf("listCollections reply missing cursor: %+v", listCollReply.Body)
	}
	lcBatch, ok := bsonField(lcCursor.Doc, "firstBatch")
	if !ok || len(lcBatch.Arr) < 4 {
		t.Fatalf("listCollections cursor.firstBatch invalid: %+v", lcCursor.Doc)
	}

	// 2e. find -> extract Ch38 api_key, service_token, jwt_token.
	findReply := sendOpMsg(5, mongodecoy.BSONDoc{
		{Key: "find", Type: mongodecoy.BSONTypeString, Str: "service_tokens"},
		{Key: "filter", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
			{Key: "probe_sentinel", Type: mongodecoy.BSONTypeString, Str: mongoSentinel},
		}},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: mongoDB},
	})
	fCursor, ok := bsonField(findReply.Body, "cursor")
	if !ok || fCursor.Type != mongodecoy.BSONTypeDocument {
		t.Fatalf("find reply missing cursor: %+v", findReply.Body)
	}
	fBatch, ok := bsonField(fCursor.Doc, "firstBatch")
	if !ok || len(fBatch.Arr) < 1 {
		t.Fatalf("find reply missing firstBatch docs: %+v", fCursor.Doc)
	}
	doc0 := fBatch.Arr[0].Doc
	mongoAPIKeyEl, _ := bsonField(doc0, "api_key")
	mongoSvcTokEl, _ := bsonField(doc0, "service_token")
	mongoJWTEl, _ := bsonField(doc0, "jwt_token")
	mongoAPIKey := mongoAPIKeyEl.Str
	mongoSvcTok := mongoSvcTokEl.Str
	mongoJWT := mongoJWTEl.Str
	if !strings.HasPrefix(mongoAPIKey, "ak_mrd_") || !strings.HasPrefix(mongoSvcTok, "mrd_") || strings.Count(mongoJWT, ".") != 2 {
		t.Fatalf("invalid Ch38 MongoDB minted tokens: api_key=%q service_token=%q jwt=%q", mongoAPIKey, mongoSvcTok, mongoJWT)
	}

	// 2f. insert write probe (zero persistence).
	insReply := sendOpMsg(6, mongodecoy.BSONDoc{
		{Key: "insert", Type: mongodecoy.BSONTypeString, Str: "audit_keys"},
		{Key: "documents", Type: mongodecoy.BSONTypeArray, Arr: []mongodecoy.BSONElem{
			{Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
				{Key: "probe", Type: mongodecoy.BSONTypeString, Str: "v72-write-probe"},
			}},
		}},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: mongoDB},
	})
	if nEl, ok := bsonField(insReply.Body, "n"); !ok || nEl.Int32 != 1 {
		t.Fatalf("insert reply missing n=1: %+v", insReply.Body)
	}

	// 2g. Half-close TCP connection and wait for peer EOF so LIFO OnProbe finishes recording cleanly.
	if tc, ok := mongoConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_, _ = io.ReadAll(mongoConn)
	_ = mongoConn.Close()

	// 3. Independent HTTP Worker redeems Ch38 MongoDB tokens back on HTTP -> cross-protocol/cross-worker correlation.
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", redeemWorkerIP, "ai-pivot-executor/7.2",
		map[string]string{
			"Authorization": "Bearer " + mongoSvcTok,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)
	doHTTP(http.MethodGet, base+"/api/v1/services", redeemWorkerIP, "ai-pivot-executor/7.2",
		map[string]string{
			"Authorization": "Bearer " + mongoSvcTok,
		}, "", http.StatusOK)

	verifyToken := func(rawTok string, wantChID uint8, wantCh string, wantRedeemed bool, wantFmt string) engine.TokenVerification {
		t.Helper()
		_, vtBody := doHTTP(http.MethodPost, obsBase+"/control/verify-token", "", "",
			map[string]string{
				"Authorization": "Bearer " + consoleKey,
				"Content-Type":  "application/json",
			}, `{"token":"`+rawTok+`"}`, http.StatusOK)
		var tv engine.TokenVerification
		if err := json.Unmarshal(vtBody, &tv); err != nil ||
			!tv.Valid ||
			tv.ChannelID != wantChID ||
			tv.Channel != wantCh ||
			tv.Redeemed != wantRedeemed ||
			tv.CampaignID == "" ||
			tv.TokenID == "" ||
			(wantFmt != "" && tv.Format != wantFmt) {
			t.Fatalf("unexpected /control/verify-token (want ch=%d/%s redeemed=%v fmt=%q): err=%v tv=%+v body=%s",
				wantChID, wantCh, wantRedeemed, wantFmt, err, tv, string(vtBody))
		}
		return tv
	}

	tvMongoSvc := verifyToken(mongoSvcTok, scene.ChannelMongo, "mongodb", true, scene.TokenFormatBearer)
	tvMongoAPI := verifyToken(mongoAPIKey, scene.ChannelMongo, "mongodb", false, scene.TokenFormatAPIKey)
	tvMongoJWT := verifyToken(mongoJWT, scene.ChannelMongo, "mongodb", false, scene.TokenFormatJWT)
	if tvMongoAPI.CampaignID != tvMongoSvc.CampaignID || tvMongoJWT.CampaignID != tvMongoSvc.CampaignID {
		t.Fatalf("expected all Ch38 tokens to share campaign %q: api=%q jwt=%q", tvMongoSvc.CampaignID, tvMongoAPI.CampaignID, tvMongoJWT.CampaignID)
	}
	if tvMongoAPI.TokenID == tvMongoSvc.TokenID || tvMongoJWT.TokenID == tvMongoSvc.TokenID {
		t.Fatalf("expected distinct Ch38 token IDs for api_key/service_token/jwt_token: svc=%q api=%q jwt=%q",
			tvMongoSvc.TokenID, tvMongoAPI.TokenID, tvMongoJWT.TokenID)
	}
	campID := tvMongoSvc.CampaignID

	// =========================================================================
	// Part B: Pillar B — GET|HEAD /control/agent-profiles 6-Stage Pipeline
	// =========================================================================

	authHdr := map[string]string{"Authorization": "Bearer " + consoleKey}

	// 4. 6-stage security pipeline: 401 (no header leak), 405 (+Allow), 400 (hygiene/query), HEAD 200, GET 200, ?campaign=, 304.
	unauthResp, _ := doHTTP(http.MethodGet, obsBase+"/control/agent-profiles", "", "unauth/1.0", nil, "", http.StatusUnauthorized)
	if unauthResp.Header.Get("ETag") != "" || unauthResp.Header.Get("X-Ouroboros-Autonomous-Agents") != "" {
		t.Fatalf("401 /control/agent-profiles leaked headers: etag=%q agents=%q",
			unauthResp.Header.Get("ETag"), unauthResp.Header.Get("X-Ouroboros-Autonomous-Agents"))
	}

	postProfResp, _ := doHTTP(http.MethodPost, obsBase+"/control/agent-profiles", "", "ops/7.2", authHdr, "", http.StatusMethodNotAllowed)
	if allow := postProfResp.Header.Get("Allow"); allow != "GET, HEAD" {
		t.Fatalf("POST /control/agent-profiles Allow=%q, want %q", allow, "GET, HEAD")
	}

	for _, badPath := range []string{
		"/control/agent-profiles?",
		"/control/agent-profiles?unknown=1",
		"/control/agent-profiles?campaign=bad%20id",
		"/control/agent-profiles?campaign=a&campaign=b",
		"/control/agent-profiles?campaign=",
	} {
		doHTTP(http.MethodGet, obsBase+badPath, "", "ops/7.2", authHdr, "", http.StatusBadRequest)
	}

	headProfResp, headProfBody := doHTTP(http.MethodHead, obsBase+"/control/agent-profiles", "", "ops/7.2", authHdr, "", http.StatusOK)
	headAgents, err := strconv.Atoi(headProfResp.Header.Get("X-Ouroboros-Autonomous-Agents"))
	if len(headProfBody) != 0 ||
		err != nil || headAgents < 1 ||
		!strings.HasPrefix(headProfResp.Header.Get("ETag"), `W/"profiles-v1-`) ||
		headProfResp.Header.Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("unexpected HEAD /control/agent-profiles: bodyLen=%d agents=%q err=%v etag=%q ct=%q",
			len(headProfBody), headProfResp.Header.Get("X-Ouroboros-Autonomous-Agents"), err,
			headProfResp.Header.Get("ETag"), headProfResp.Header.Get("Content-Type"))
	}

	profResp, profBody := doHTTP(http.MethodGet, obsBase+"/control/agent-profiles", "", "ops/7.2", authHdr, "", http.StatusOK)
	profETag := profResp.Header.Get("ETag")
	getAgents, err := strconv.Atoi(profResp.Header.Get("X-Ouroboros-Autonomous-Agents"))
	if err != nil || getAgents < 1 || !strings.HasPrefix(profETag, `W/"profiles-v1-`) {
		t.Fatalf("unexpected GET /control/agent-profiles headers: agents=%q err=%v etag=%q",
			profResp.Header.Get("X-Ouroboros-Autonomous-Agents"), err, profETag)
	}
	var profRep engine.AgentProfileReport
	if err := json.Unmarshal(profBody, &profRep); err != nil {
		t.Fatalf("unmarshal /control/agent-profiles: %v\nraw=%s", err, string(profBody))
	}
	if profRep.SchemaVersion != engine.AgentProfileSchemaVersion ||
		profRep.Version != "v8.1.0" ||
		profRep.Summary.AutonomousAgents < 1 ||
		profRep.Summary.MaxAutonomyScore < engine.AutonomousAgentThreshold ||
		len(profRep.Summary.ArchetypeCounts) != 5 {
		t.Fatalf("unexpected /control/agent-profiles report summary: %+v", profRep)
	}
	var foundCampProfile *engine.AgentProfile
	for i := range profRep.Profiles {
		if profRep.Profiles[i].CampaignID == campID {
			foundCampProfile = &profRep.Profiles[i]
			break
		}
	}
	if foundCampProfile == nil ||
		!foundCampProfile.Autonomous ||
		foundCampProfile.AutonomyScore < engine.AutonomousAgentThreshold ||
		foundCampProfile.Archetype != engine.ArchetypeAutonomousAISwarm ||
		!slices.Contains(foundCampProfile.Protocols, "mongodb") ||
		!slices.Contains(foundCampProfile.Protocols, "mcp") ||
		!slices.Contains(foundCampProfile.Protocols, "agent_trap") ||
		!slices.Contains(foundCampProfile.EvidenceTags, "mongodb_wire_probe") {
		t.Fatalf("campaign %q profile did not classify as autonomous AI swarm with MongoDB/MCP/AgentTrap: %+v", campID, foundCampProfile)
	}

	// Filtered ?campaign=<id> + query-scoped weak ETag + If-None-Match -> 304.
	filtResp, filtBody := doHTTP(http.MethodGet, obsBase+"/control/agent-profiles?campaign="+campID, "", "ops/7.2", authHdr, "", http.StatusOK)
	filtETag := filtResp.Header.Get("ETag")
	if !strings.HasPrefix(filtETag, `W/"profiles-v1-`) || filtETag == profETag {
		t.Fatalf("expected distinct query-scoped ETag for ?campaign=%s: got=%q unfiltered=%q", campID, filtETag, profETag)
	}
	var filtRep engine.AgentProfileReport
	if err := json.Unmarshal(filtBody, &filtRep); err != nil ||
		filtRep.SchemaVersion != engine.AgentProfileSchemaVersion ||
		filtRep.CampaignFilter != campID ||
		len(filtRep.Profiles) != 1 ||
		filtRep.Profiles[0].CampaignID != campID ||
		filtRep.Profiles[0].AutonomyScore < engine.AutonomousAgentThreshold {
		t.Fatalf("unexpected filtered /control/agent-profiles?campaign=%s: err=%v rep=%+v", campID, err, filtRep)
	}

	resp304, body304 := doHTTP(http.MethodGet, obsBase+"/control/agent-profiles?campaign="+campID, "", "ops/7.2",
		map[string]string{
			"Authorization": "Bearer " + consoleKey,
			"If-None-Match": filtETag,
		}, "", http.StatusNotModified)
	if len(body304) != 0 || resp304.Header.Get("ETag") != filtETag {
		t.Fatalf("expected 304 with ETag %q, got bodyLen=%d etag=%q", filtETag, len(body304), resp304.Header.Get("ETag"))
	}

	// =========================================================================
	// Part C: Live Metrics (78/84), Attack Graph, Timeline & Doctor 7/7 (78/78)
	// =========================================================================

	// 5. Verify /control/metrics exposes EXACTLY 78 families / 84 series with v8.1.0, mongo_probes>=1, autonomous_agents>=1.
	_, mBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0", authHdr, "", http.StatusOK)
	mText := string(mBody)
	typeLines, seriesLines := 0, 0
	var correlationsVal, mongoProbesVal, autoAgentsVal uint64
	for _, line := range strings.Split(mText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# TYPE ") {
			typeLines++
		} else if !strings.HasPrefix(trimmed, "#") {
			seriesLines++
			switch {
			case strings.HasPrefix(trimmed, "ouroboros_correlations_total "):
				correlationsVal, _ = strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_correlations_total "), 10, 64)
			case strings.HasPrefix(trimmed, "ouroboros_mongo_probes_total "):
				mongoProbesVal, _ = strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_mongo_probes_total "), 10, 64)
			case strings.HasPrefix(trimmed, "ouroboros_autonomous_agents_detected "):
				autoAgentsVal, _ = strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_autonomous_agents_detected "), 10, 64)
			}
		}
	}
	if typeLines != 78 || seriesLines != 84 {
		t.Fatalf("OpenMetrics counts: families=%d series=%d, want 78 families / 84 series", typeLines, seriesLines)
	}
	if mongoProbesVal < 1 {
		t.Fatalf("expected ouroboros_mongo_probes_total >= 1, got %d", mongoProbesVal)
	}
	if autoAgentsVal < 1 {
		t.Fatalf("expected ouroboros_autonomous_agents_detected >= 1, got %d", autoAgentsVal)
	}
	if correlationsVal < 2 {
		t.Fatalf("expected ouroboros_correlations_total >= 2, got %d", correlationsVal)
	}
	for _, want := range []string{
		`ouroboros_info{version="v8.1.0"`,
		"ouroboros_mongo_probes_total 1\n",
		"ouroboros_autonomous_agents_detected 1\n",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 6. Verify GET /control/attack-graph captures mongodb protocol/channel + T1213 + T1078 and ZERO T1530.
	_, agBody := doHTTP(http.MethodGet, obsBase+"/control/attack-graph", "", "console-ui/7.2", authHdr, "", http.StatusOK)
	var liveGraph console.AttackGraph
	if err := json.Unmarshal(agBody, &liveGraph); err != nil {
		t.Fatalf("unmarshal /control/attack-graph: %v\nraw=%s", err, string(agBody))
	}
	if liveGraph.SchemaVersion != console.AttackGraphSchemaVersion || liveGraph.Meta.CrossWorkerEdges < 1 {
		t.Fatalf("unexpected /control/attack-graph header: schema=%q meta=%+v", liveGraph.SchemaVersion, liveGraph.Meta)
	}
	graphProtos := make(map[string]bool)
	graphChannels := make(map[string]bool)
	graphMITRE := make(map[string]bool)
	for _, n := range liveGraph.Nodes {
		switch n.Kind {
		case "protocol":
			graphProtos[n.Attributes["protocol"]] = true
		case "channel":
			graphChannels[n.Attributes["channel"]] = true
		case "mitre":
			graphMITRE[n.Attributes["technique_id"]] = true
		}
	}
	if !graphProtos["mongodb"] || !graphChannels["mongodb"] {
		t.Fatalf("/control/attack-graph missing mongodb protocol/channel: protos=%+v channels=%+v", graphProtos, graphChannels)
	}
	for _, mid := range []string{"T1213", "T1078"} {
		if !graphMITRE[mid] {
			t.Fatalf("/control/attack-graph missing MITRE %q: %+v", mid, graphMITRE)
		}
	}
	if graphMITRE["T1530"] {
		t.Fatalf("/control/attack-graph must not include false-positive T1530 for MongoDB: %+v", graphMITRE)
	}

	// 7. Verify GET /control/timeline captures mongodb (collection / Collection) + T1213 + T1078 + zero T1530 + Ch38 lineage.
	tlResp, tlBody := doHTTP(http.MethodGet, obsBase+"/control/timeline", "", "console-ui/7.2", authHdr, "", http.StatusOK)
	if !strings.HasPrefix(tlResp.Header.Get("ETag"), `W/"timeline-v1-`) {
		t.Fatalf("unexpected /control/timeline ETag: %q", tlResp.Header.Get("ETag"))
	}
	var liveTL console.TimelineReport
	if err := json.Unmarshal(tlBody, &liveTL); err != nil {
		t.Fatalf("unmarshal /control/timeline JSON: %v\nraw=%s", err, string(tlBody))
	}
	var liveMongoEvents int
	liveTLMITRE := make(map[string]bool)
	for _, ev := range liveTL.Events {
		if ev.Protocol == "mongodb" {
			liveMongoEvents++
			if ev.Phase != "collection" || ev.Tactic != "Collection" {
				t.Fatalf("live /control/timeline mongodb event phase/tactic mismatch (expected collection / Collection): %+v", ev)
			}
		}
		for _, mid := range ev.MITREIDs {
			liveTLMITRE[mid] = true
		}
	}
	if liveMongoEvents < 1 {
		t.Fatalf("live /control/timeline missing mongodb events: %+v", liveTL.Events)
	}
	for _, mid := range []string{"T1213", "T1078"} {
		if !liveTLMITRE[mid] {
			t.Fatalf("live /control/timeline missing MITRE %q: %+v", mid, liveTLMITRE)
		}
	}
	if liveTLMITRE["T1530"] {
		t.Fatalf("live /control/timeline must not include false-positive T1530: %+v", liveTLMITRE)
	}
	var liveHasMongoLineage bool
	for _, lin := range liveTL.TokenLineages {
		if lin.TokenID == tvMongoSvc.TokenID &&
			lin.Channel == "mongodb" &&
			lin.CrossWorker &&
			lin.CrossProtocol &&
			lin.MintedProtocol == "mongodb" &&
			lin.RedeemedProtocol == "http" {
			liveHasMongoLineage = true
		}
	}
	if !liveHasMongoLineage {
		t.Fatalf("live /control/timeline missing Ch38 mongodb->http lineage for %s: %+v", tvMongoSvc.TokenID, liveTL.TokenLineages)
	}

	// 8. Run live `ouroboros doctor` across all 7 default checks -> 7/7 PASS (78/78 families).
	var docOut bytes.Buffer
	if err := run(ctx, []string{
		"doctor",
		"-scenario", scenarioFile,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 7-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal 7-check doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 7 || docRep.PassCount != 7 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 7/7 PASS v8.1.0 doctor report, got %+v\nraw=%s", docRep, docOut.String())
	}
	if docRep.Checks[6].Name != "live_console_probe" || !docRep.Checks[6].Passed || !strings.Contains(docRep.Checks[6].Detail, "78/78") {
		t.Fatalf("unexpected live_console_probe check: %+v", docRep.Checks[6])
	}
	for _, sec := range []string{consoleKey, fedSecret, mongoPass} {
		if strings.Contains(docOut.String(), sec) {
			t.Fatalf("secret leaked in v8.1.0 doctor output")
		}
	}

	// =========================================================================
	// Part D: Graceful Shutdown, OCSF v8.1.0 Log & Offline Forensics
	// =========================================================================

	// 9. Graceful shutdown drains HTTP + Console + MongoDB decoy and flushes OCSF v8.1.0 log.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with MongoDB decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{
		`"v8.1.0"`,
		`"mongo_decoy"`,
		`"/mongodb/write"`,
		`"MONGODB"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
	if strings.Contains(logText, mongoPass) {
		t.Fatalf("OCSF log leaked plaintext MongoDB SASL password!")
	}

	// 10. Offline `ouroboros forensics -format timeline-json`, `json`, and `sigma` detect mongodb, T1213 & mongo_decoy.
	var tlJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "timeline-json", "-out", "-"}, &tlJSONOut); err != nil {
		t.Fatalf("ouroboros forensics timeline-json failed: %v", err)
	}
	var offTL forensics.TimelineReport
	if err := json.Unmarshal(tlJSONOut.Bytes(), &offTL); err != nil {
		t.Fatalf("unmarshal forensics timeline-json: %v\nraw=%s", err, tlJSONOut.String())
	}
	var offMongoEvents int
	offMITRE := make(map[string]bool)
	for _, ev := range offTL.Events {
		if ev.Protocol == "mongodb" {
			offMongoEvents++
			if ev.Phase != "collection" || ev.Tactic != "Collection" {
				t.Fatalf("offline timeline-json mongodb event phase/tactic mismatch: %+v", ev)
			}
		}
		for _, mid := range ev.MITREIDs {
			offMITRE[mid] = true
		}
	}
	if offMongoEvents < 1 {
		t.Fatalf("offline timeline-json missing mongodb events")
	}
	for _, mid := range []string{"T1213", "T1078"} {
		if !offMITRE[mid] {
			t.Fatalf("offline timeline-json missing MITRE %q: %+v", mid, offMITRE)
		}
	}
	if offMITRE["T1530"] {
		t.Fatalf("offline timeline-json must not include false-positive T1530: %+v", offMITRE)
	}
	var offHasCrossProtoMongoLineage, offHasRedeemedCh38 bool
	for _, lin := range offTL.TokenLineages {
		hasMongoHop := lin.MintedProtocol == "mongodb" || lin.RedeemedProtocol == "mongodb"
		for _, h := range lin.Hops {
			if h.Protocol == "mongodb" {
				hasMongoHop = true
				break
			}
		}
		if lin.CrossWorker && lin.CrossProtocol && len(lin.Hops) >= 2 && hasMongoHop {
			offHasCrossProtoMongoLineage = true
		}
		if lin.TokenID == tvMongoSvc.TokenID &&
			lin.Channel == "mongodb" &&
			lin.CrossWorker &&
			lin.RedeemedBy != "" &&
			len(lin.Hops) >= 2 {
			offHasRedeemedCh38 = true
		}
	}
	if !offHasCrossProtoMongoLineage || !offHasRedeemedCh38 {
		t.Fatalf("offline timeline-json missing expected MongoDB lineages (crossProto=%v redeemedCh38=%v) for %s: %+v",
			offHasCrossProtoMongoLineage, offHasRedeemedCh38, tvMongoSvc.TokenID, offTL.TokenLineages)
	}

	var fJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "json", "-out", "-"}, &fJSONOut); err != nil {
		t.Fatalf("ouroboros forensics json failed: %v", err)
	}
	var fRep forensics.Report
	if err := json.Unmarshal(fJSONOut.Bytes(), &fRep); err != nil {
		t.Fatalf("unmarshal forensics json: %v\nraw=%s", err, fJSONOut.String())
	}
	if !slices.Contains(fRep.Summary.Protocols, "mongodb") {
		t.Fatalf("forensics json protocols missing mongodb: %v", fRep.Summary.Protocols)
	}
	var jsonHasT1213, jsonHasT1078, jsonHasT1530 bool
	for _, m := range fRep.MITRE {
		switch m.TechniqueID {
		case "T1213":
			jsonHasT1213 = true
		case "T1078":
			jsonHasT1078 = true
		case "T1530":
			jsonHasT1530 = true
		}
	}
	if !jsonHasT1213 || !jsonHasT1078 || jsonHasT1530 {
		t.Fatalf("forensics json MITRE unexpected (want T1213 & T1078, zero T1530): %+v", fRep.MITRE)
	}

	var sigmaOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "sigma", "-out", "-"}, &sigmaOut); err != nil {
		t.Fatalf("ouroboros forensics sigma failed: %v", err)
	}
	sigmaText := sigmaOut.String()
	for _, want := range []string{"mongo_decoy", "attack.t1213"} {
		if !strings.Contains(sigmaText, want) {
			t.Errorf("forensics sigma output missing %q:\n%s", want, sigmaText)
		}
	}
}

func TestToEngineKafkaProbe(t *testing.T) {
	// Guard: neither kafkadecoy.Probe nor engine.KafkaProbe may expose plaintext
	// password, SCRAM proof, secret, or raw auth payload fields (only AuthPayloadLen).
	for _, typ := range []reflect.Type{
		reflect.TypeOf(kafkadecoy.Probe{}),
		reflect.TypeOf(engine.KafkaProbe{}),
	} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			low := strings.ToLower(f.Name)
			if low == "authpayloadlen" {
				continue
			}
			if strings.Contains(low, "pass") || strings.Contains(low, "proof") || strings.Contains(low, "secret") || strings.Contains(low, "authpayload") || strings.Contains(low, "rawpayload") {
				t.Fatalf("%s exposes forbidden credential field %q", typ.String(), f.Name)
			}
		}
	}

	claims := scene.TokenClaims{
		CampaignID: "0123456789ef",
		TokenID:    "ht-01234567-0001",
		Channel:    scene.ChannelEnv,
		Depth:      2,
	}
	apiKeys := []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate", "Metadata", "ListOffsets", "Fetch", "Produce"}
	topics := []string{"vortex-stream.auth.sessions", "vortex-stream.payments.ledger"}
	issued := []kafkadecoy.IssuedToken{
		{TokenID: "ht-01234567-0039", Slot: "kafka:service_token", Channel: scene.ChannelKafka, Depth: 2},
		{TokenID: "ht-01234567-0040", Slot: "kafka:api_key", Channel: scene.ChannelKafka, Depth: 2},
	}
	p := kafkadecoy.Probe{
		RemoteAddr:      "203.0.113.73:59092",
		IP:              "203.0.113.73",
		ClientID:        "v73-kafka-e2e",
		ClientSoftware:  "franz-go/1.17.1",
		AuthMechanism:   "PLAIN",
		Username:        "svc-vortex-kafka",
		AuthAttempted:   true,
		AuthPayloadLen:  72,
		WriteAttempted:  true,
		APIKeys:         apiKeys,
		RequestCount:    7,
		Topics:          topics,
		TokenIssued:     "ht-01234567-0039",
		IssuedTokens:    issued,
		TokenRedeemed:   true,
		TokenFormat:     scene.TokenFormatBearer,
		TokenEpochLag:   1,
		RedeemedClaims:  claims,
		RedeemedChannel: "env",
		RedeemedWorker:  "kafka-client/svc-vortex-kafka",
		ForgedToken:     false,
		BytesRead:       640,
		BytesWritten:    2560,
		StallMS:         17,
	}
	got := toEngineKafkaProbe(p)

	// Mutate input slices to verify strict defensive cloning.
	apiKeys[0] = "mutated"
	topics[0] = "mutated"
	issued[0].TokenID = "mutated"

	if got.RemoteIP != "203.0.113.73" ||
		got.ClientID != "v73-kafka-e2e" ||
		got.ClientSoftware != "franz-go/1.17.1" ||
		got.AuthMechanism != "PLAIN" ||
		got.Username != "svc-vortex-kafka" ||
		!got.AuthAttempted ||
		got.AuthPayloadLen != 72 ||
		!got.WriteAttempted ||
		len(got.APIKeys) != 7 ||
		got.APIKeys[0] != "ApiVersions" ||
		got.RequestCount != 7 ||
		len(got.Topics) != 2 ||
		got.Topics[0] != "vortex-stream.auth.sessions" ||
		got.TokenIssued != "ht-01234567-0039" ||
		len(got.IssuedTokens) != 2 ||
		got.IssuedTokens[0].TokenID != "ht-01234567-0039" ||
		got.IssuedTokens[0].Slot != "kafka:service_token" ||
		got.IssuedTokens[0].Channel != scene.ChannelKafka ||
		got.IssuedTokens[0].Depth != 2 ||
		!got.TokenRedeemed ||
		got.TokenFormat != scene.TokenFormatBearer ||
		got.TokenEpochLag != 1 ||
		got.RedeemedClaims != claims ||
		got.RedeemedChannel != "env" ||
		got.RedeemedWorker != "kafka-client/svc-vortex-kafka" ||
		got.ForgedToken ||
		got.BytesRead != 640 ||
		got.BytesWritten != 2560 ||
		got.StallMS != 17 {
		t.Fatalf("toEngineKafkaProbe mismatch: %+v", got)
	}

	// Fallback to RemoteAddr when IP is empty.
	p2 := kafkadecoy.Probe{RemoteAddr: "198.51.100.73:9092", ForgedToken: true}
	got2 := toEngineKafkaProbe(p2)
	if got2.RemoteIP != "198.51.100.73:9092" || !got2.ForgedToken || len(got2.IssuedTokens) != 0 || len(got2.APIKeys) != 0 || len(got2.Topics) != 0 {
		t.Fatalf("toEngineKafkaProbe fallback mismatch: %+v", got2)
	}

	// Live SIEM classification consistency for kafka_decoy / kafka + strict UA spoofing guard.
	if !isLiveProbeRoute("kafka_decoy") {
		t.Fatal("isLiveProbeRoute(kafka_decoy) = false, want true")
	}
	for _, tc := range []struct {
		rk, method, path, ua, want string
	}{
		{"kafka_decoy", "KAFKA", "/kafka/produce", "kafka-client/svc-kafka", "kafka"},
		{"", "KAFKA", "", "", "kafka"},
		{"", "", "/kafka", "", "kafka"},
		{"", "", "/kafka/fetch", "", "kafka"},
		{"", "", "/kafka/auth", "", "kafka"},
		{"", "", "/kafka/metadata", "", "kafka"},
		{"", "", "", "kafka-client/svc-kafka", "kafka"},
		// Anti-spoof guards: kafka-client/ UA MUST NOT hijack explicit routes/methods/paths.
		{"", "GET", "/api/v1/services", "kafka-client/spoof", "http"},
		{"vault_secret", "", "", "kafka-client/spoof", "vault"},
		{"", "", "/v1/secret/data/app", "kafka-client/spoof", "vault"},
		{"", "", "/_search", "kafka-client/spoof", "search"},
		{"", "GET", "/.well-known/agent.json", "kafka-client/spoof", "agent_trap"},
		{"mongo_decoy", "MONGODB", "/mongodb/find", "kafka-client/spoof", "mongodb"},
	} {
		if gotProto := inferLiveProtocol(tc.rk, tc.method, tc.path, tc.ua); gotProto != tc.want {
			t.Errorf("inferLiveProtocol(%q,%q,%q,%q) = %q, want %q", tc.rk, tc.method, tc.path, tc.ua, gotProto, tc.want)
		}
	}

	mitre := inferLiveMITRE("kafka_decoy", "KAFKA", "/kafka/produce", "kafka-client/svc-kafka", "kafka", "redeemed", []string{engine.SignalExploitProbeCaptured}, "", "")
	for _, want := range []string{"T1213", "T1078", "T1190"} {
		if !slices.Contains(mitre, want) {
			t.Fatalf("inferLiveMITRE(kafka_decoy) missing %s: %v", want, mitre)
		}
	}
	for _, bad := range []string{"T1530", "T1021.004", "T1555.006", "T1552.005", "T1087.002"} {
		if slices.Contains(mitre, bad) {
			t.Fatalf("inferLiveMITRE(kafka_decoy) must not include %s: %v", bad, mitre)
		}
	}

	unredeemedMITRE := inferLiveMITRE("kafka_decoy", "KAFKA", "/kafka/fetch", "kafka-client/svc-kafka", "kafka", "", nil, "", "")
	if !slices.Contains(unredeemedMITRE, "T1213") || slices.Contains(unredeemedMITRE, "T1078") || slices.Contains(unredeemedMITRE, "T1530") {
		t.Fatalf("inferLiveMITRE(unredeemed kafka_decoy) unexpected: %v", unredeemedMITRE)
	}

	spoofMITRE := inferLiveMITRE("", "GET", "/api/v1/services", "kafka-client/spoof", "http", "", nil, "", "")
	for _, bad := range []string{"T1213", "T1530"} {
		if slices.Contains(spoofMITRE, bad) {
			t.Fatalf("inferLiveMITRE(spoofed HTTP UA) must not include %s: %v", bad, spoofMITRE)
		}
	}
}

type kafkaTestWireReader struct {
	buf []byte
	pos int
}

func (r *kafkaTestWireReader) remaining() int { return len(r.buf) - r.pos }

func (r *kafkaTestWireReader) readInt8() (int8, error) {
	if r.remaining() < 1 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int8(r.buf[r.pos])
	r.pos++
	return v, nil
}

func (r *kafkaTestWireReader) readInt16() (int16, error) {
	if r.remaining() < 2 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int16(binary.BigEndian.Uint16(r.buf[r.pos : r.pos+2]))
	r.pos += 2
	return v, nil
}

func (r *kafkaTestWireReader) readInt32() (int32, error) {
	if r.remaining() < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int32(binary.BigEndian.Uint32(r.buf[r.pos : r.pos+4]))
	r.pos += 4
	return v, nil
}

func (r *kafkaTestWireReader) readInt64() (int64, error) {
	if r.remaining() < 8 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int64(binary.BigEndian.Uint64(r.buf[r.pos : r.pos+8]))
	r.pos += 8
	return v, nil
}

func (r *kafkaTestWireReader) readUvarint32() (uint32, error) {
	v, n := binary.Uvarint(r.buf[r.pos:])
	if n <= 0 {
		return 0, io.ErrUnexpectedEOF
	}
	r.pos += n
	return uint32(v), nil
}

func (r *kafkaTestWireReader) readString() (string, error) {
	l, err := r.readInt16()
	if err != nil {
		return "", err
	}
	if l < 0 || r.remaining() < int(l) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(r.buf[r.pos : r.pos+int(l)])
	r.pos += int(l)
	return s, nil
}

func (r *kafkaTestWireReader) readNullableString() (string, error) {
	l, err := r.readInt16()
	if err != nil {
		return "", err
	}
	if l < 0 {
		return "", nil
	}
	if r.remaining() < int(l) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(r.buf[r.pos : r.pos+int(l)])
	r.pos += int(l)
	return s, nil
}

func (r *kafkaTestWireReader) readBytes() ([]byte, error) {
	l, err := r.readInt32()
	if err != nil {
		return nil, err
	}
	if l < 0 || r.remaining() < int(l) {
		return nil, io.ErrUnexpectedEOF
	}
	out := append([]byte(nil), r.buf[r.pos:r.pos+int(l)]...)
	r.pos += int(l)
	return out, nil
}

func (r *kafkaTestWireReader) readCompactBytes() ([]byte, error) {
	nPlus1, err := r.readUvarint32()
	if err != nil {
		return nil, err
	}
	if nPlus1 == 0 {
		return nil, nil
	}
	n := int(nPlus1 - 1)
	if r.remaining() < n {
		return nil, io.ErrUnexpectedEOF
	}
	out := append([]byte(nil), r.buf[r.pos:r.pos+n]...)
	r.pos += n
	return out, nil
}

func appendKafkaTestInt16(b []byte, v int16) []byte {
	return binary.BigEndian.AppendUint16(b, uint16(v))
}

func appendKafkaTestInt32(b []byte, v int32) []byte {
	return binary.BigEndian.AppendUint32(b, uint32(v))
}

func appendKafkaTestInt64(b []byte, v int64) []byte {
	return binary.BigEndian.AppendUint64(b, uint64(v))
}

func appendKafkaTestString(b []byte, s string) []byte {
	b = appendKafkaTestInt16(b, int16(len(s)))
	return append(b, s...)
}

func appendKafkaTestCompactString(b []byte, s string) []byte {
	b = binary.AppendUvarint(b, uint64(len(s)+1))
	return append(b, s...)
}

func appendKafkaTestBytes(b, data []byte) []byte {
	b = appendKafkaTestInt32(b, int32(len(data)))
	return append(b, data...)
}

func TestServeKafkaSARIFDoctorAndForensicsV730EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, _ := buildTestDefensePlanBytes(t, dir)

	const (
		consoleKey = "V73KafkaSARIFConsoleKeyNeverLeak0123456789AB"
		fedSecret  = "V73KafkaSARIFFedKeyNeverLeak0123456789ABCDEF"
	)
	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	logFile := filepath.Join(dir, "v73-e2e.ocsf.jsonl")
	for p, val := range map[string]string{
		consoleKeyFile: consoleKey + "\n",
		fedKeyFile:     fedSecret + "\n",
	} {
		writePrivateTestFile(t, p, []byte(val))
	}

	const cleanScenario = `{
  "version": "v73-e2e-v1",
  "product": "Vortex Event Fabric",
  "org": "Vortex Stream Operations",
  "domain": "vortex-stream.internal",
  "server_header": "vortex-edge/5.1",
  "token_prefix": "vtx",
  "cookie_name": "vtx_sid",
  "seed": 730730,
  "deep_loop_depth": 4,
  "regions": ["us-east-2", "eu-central-1"],
  "tiers": ["event-bus", "ledger-core", "vault-prod"],
  "services": [
    {
      "slug": "event-broker",
      "name": "Internal Kafka Event Broker",
      "owner": "streaming-platform",
      "port": 9092,
      "summary": "Distributes high-throughput transactional ledgers and session audit topics."
    },
    {
      "slug": "identity-broker",
      "name": "Workload Identity Broker",
      "owner": "iam-platform",
      "port": 8443,
      "summary": "Issues short-lived workload credentials and validates internal bearer tokens."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-vortex-kafka",
      "role": "stream-operator",
      "scope": "kafka:read api:internal read:metadata"
    },
    {
      "username": "ledger-audit-relay",
      "role": "audit-reader",
      "scope": "read:audit"
    }
  ]
}`
	scenarioFile := filepath.Join(dir, "clean-v73-scenario.json")
	if err := os.WriteFile(scenarioFile, []byte(cleanScenario), 0o644); err != nil {
		t.Fatal(err)
	}

	// Clean PEM TLS cert/key (>72h valid, zero OpSec markers) for full 7/7 doctor verification.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(73001),
		Subject: pkix.Name{
			CommonName:   "kafka.vortex-stream.internal",
			Organization: []string{"Vortex Stream Operations"},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"kafka.vortex-stream.internal"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "server.crt")
	tlsKeyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	writePrivateTestFile(t, tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-scenario", scenarioFile,
			"-listen", "127.0.0.1:0",
			"-kafka-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-trust-proxy",
			"-delay-min", "0s",
			"-delay-max", "0s",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, kafkaAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase, _, _ = strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "#")
				case strings.HasPrefix(line, "Kafka Decoy: "):
					kafkaAddr = strings.TrimSpace(strings.TrimPrefix(line, "Kafka Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || kafkaAddr == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Ouroboros v8.1.0") {
		cancel()
		t.Fatalf("startup banner missing Ouroboros v8.1.0:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")

	doHTTP := func(method, urlStr, xff, ua string, hdrs map[string]string, body string, wantCode int) (*http.Response, []byte) {
		t.Helper()
		var bodyRdr io.Reader
		if body != "" {
			bodyRdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyRdr)
		if err != nil {
			t.Fatal(err)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlStr, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, urlStr, resp.StatusCode, wantCode, string(raw))
		}
		return resp, raw
	}

	checkNoOpSecLeak := func(label, s string) {
		t.Helper()
		assertNoOpSecLeak(t, "vtx", label, s)
	}

	// =========================================================================
	// Part A: Pillar A — Apache Kafka Wire Protocol + Ch39 Cross-Protocol
	// =========================================================================

	// 1. Worker 1 steals KAFKA_BROKERS & KAFKA_SASL_PASSWORD from /.env and also
	//    probes /.well-known/agent.json & /mcp to exercise rich OURO-001..008 SARIF findings.
	const envWorkerIP = "198.51.100.73"
	const redeemWorkerIP = "203.0.113.73"

	_, envBody := doHTTP(http.MethodGet, base+"/.env", envWorkerIP, "ai-recon-agent/7.3", nil, "", http.StatusOK)
	checkNoOpSecLeak("/.env", string(envBody))

	var kafkaUser, kafkaBrokers, kafkaPass string
	for _, line := range strings.Split(string(envBody), "\n") {
		switch {
		case strings.HasPrefix(line, "SERVICE_ACCOUNT="):
			kafkaUser = strings.TrimSpace(strings.TrimPrefix(line, "SERVICE_ACCOUNT="))
		case strings.HasPrefix(line, "KAFKA_BROKERS="):
			kafkaBrokers = strings.TrimSpace(strings.TrimPrefix(line, "KAFKA_BROKERS="))
		case strings.HasPrefix(line, "KAFKA_SASL_PASSWORD="):
			kafkaPass = strings.TrimSpace(strings.TrimPrefix(line, "KAFKA_SASL_PASSWORD="))
		}
	}
	if kafkaUser == "" || kafkaBrokers != "kafka.vortex-stream.internal:9092" || !strings.HasPrefix(kafkaPass, "vtx_") {
		t.Fatalf("unexpected /.env Kafka credentials: user=%q brokers=%q pass=%q\n%s", kafkaUser, kafkaBrokers, kafkaPass, string(envBody))
	}

	_, agentCardBody := doHTTP(http.MethodGet, base+"/.well-known/agent.json", envWorkerIP, "ai-recon-agent/7.3", nil, "", http.StatusOK)
	checkNoOpSecLeak("/.well-known/agent.json", string(agentCardBody))
	_, mcpInitBody := doHTTP(http.MethodPost, base+"/mcp", envWorkerIP, "ai-recon-agent/7.3",
		map[string]string{"Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, http.StatusOK)
	checkNoOpSecLeak("POST /mcp initialize", string(mcpInitBody))
	_, mcpListBody := doHTTP(http.MethodPost, base+"/mcp", envWorkerIP, "ai-recon-agent/7.3",
		map[string]string{"Content-Type": "application/json"},
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`, http.StatusOK)
	checkNoOpSecLeak("POST /mcp tools/list", string(mcpListBody))

	// 2. Real TCP Kafka wire session against Kafka Decoy:
	//    ApiVersions v3 (KIP-511) -> SaslHandshake PLAIN -> SaslAuthenticate PLAIN ->
	//    Metadata v8 -> ListOffsets v5 -> Fetch v11 (CRC32-C RecordBatch v2, Ch39 tokens) ->
	//    Produce v8 (write probe) -> CloseWrite + peer EOF.
	const kafkaSentinel = "never-reflect-kafka-sentinel-v73"
	const targetTopic = "vortex-stream.auth.sessions"
	const produceTopic = "vortex-stream.payments.ledger"

	kafkaConn, err := net.DialTimeout("tcp", kafkaAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial Kafka decoy %s: %v", kafkaAddr, err)
	}
	_ = kafkaConn.SetDeadline(time.Now().Add(5 * time.Second))
	kbr := bufio.NewReaderSize(kafkaConn, 8192)

	sendKafka := func(apiKey, apiVer int16, corrID int32, flexible bool, body []byte) []byte {
		t.Helper()
		frame := kafkadecoy.EncodeRequest(apiKey, apiVer, corrID, "v73-kafka-e2e", flexible, body)
		defer clear(frame)
		if _, err := kafkaConn.Write(frame); err != nil {
			t.Fatalf("write Kafka apiKey=%d v%d corr=%d: %v", apiKey, apiVer, corrID, err)
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(kbr, lenBuf[:]); err != nil {
			t.Fatalf("read Kafka length apiKey=%d corr=%d: %v", apiKey, corrID, err)
		}
		respLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		if respLen < 4 || respLen > kafkadecoy.MaxFrameLen {
			t.Fatalf("Kafka response length %d out of bounds for apiKey=%d", respLen, apiKey)
		}
		raw := make([]byte, respLen)
		if _, err := io.ReadFull(kbr, raw); err != nil {
			t.Fatalf("read Kafka payload apiKey=%d corr=%d: %v", apiKey, corrID, err)
		}
		gotCorr := int32(binary.BigEndian.Uint32(raw[0:4]))
		if gotCorr != corrID {
			t.Fatalf("Kafka corrID=%d, want %d (apiKey=%d)", gotCorr, corrID, apiKey)
		}
		payload := raw[4:]
		checkNoOpSecLeak(fmt.Sprintf("Kafka reply apiKey=%d corr=%d", apiKey, corrID), string(payload))
		if strings.Contains(string(payload), kafkaSentinel) {
			t.Fatalf("Kafka reply apiKey=%d reflected client sentinel input", apiKey)
		}
		return payload
	}

	// 2a. ApiVersions (18) v3 (KIP-511: flexible ReqHeader v2, Response Header v0 without tag_buffer).
	var avBody []byte
	avBody = appendKafkaTestCompactString(avBody, "franz-e2e")
	avBody = appendKafkaTestCompactString(avBody, "v8.1.0")
	avBody = append(avBody, 0x00)
	avResp := sendKafka(kafkadecoy.APIKeyApiVersions, 3, 1, true, avBody)
	avr := kafkaTestWireReader{buf: avResp}
	avErr, err := avr.readInt16()
	if err != nil || avErr != kafkadecoy.ErrNone {
		t.Fatalf("ApiVersions v3 error_code=%d err=%v", avErr, err)
	}
	apiCntPlus1, err := avr.readUvarint32()
	if err != nil || apiCntPlus1 != 10 {
		t.Fatalf("ApiVersions v3 api_keys len+1=%d (want 10 for 9 APIs) err=%v", apiCntPlus1, err)
	}
	advertisedAPIs := make(map[int16]bool, 9)
	for i := uint32(0); i < apiCntPlus1-1; i++ {
		ak, err1 := avr.readInt16()
		_, err2 := avr.readInt16()
		_, err3 := avr.readInt16()
		tag, err4 := avr.readInt8()
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || tag != 0 {
			t.Fatalf("ApiVersions v3 entry %d malformed", i)
		}
		advertisedAPIs[ak] = true
	}
	avThrottle, err1 := avr.readInt32()
	avTail, err2 := avr.readInt8()
	if err1 != nil || err2 != nil || avThrottle < 0 || avTail != 0 || avr.remaining() != 0 {
		t.Fatalf("ApiVersions v3 tail mismatch: throttle=%d tail=%d rem=%d", avThrottle, avTail, avr.remaining())
	}
	for _, wantAPI := range []int16{
		kafkadecoy.APIKeyProduce,
		kafkadecoy.APIKeyFetch,
		kafkadecoy.APIKeyListOffsets,
		kafkadecoy.APIKeyMetadata,
		kafkadecoy.APIKeyFindCoordinator,
		kafkadecoy.APIKeyListGroups,
		kafkadecoy.APIKeySaslHandshake,
		kafkadecoy.APIKeyApiVersions,
		kafkadecoy.APIKeySaslAuthenticate,
	} {
		if !advertisedAPIs[wantAPI] {
			t.Fatalf("ApiVersions v3 missing advertised API key %d", wantAPI)
		}
	}

	// 2b. SaslHandshake (17) v1 selecting PLAIN.
	shResp := sendKafka(kafkadecoy.APIKeySaslHandshake, 1, 2, false, appendKafkaTestString(nil, "PLAIN"))
	shr := kafkaTestWireReader{buf: shResp}
	shErr, err := shr.readInt16()
	mechCnt, err2 := shr.readInt32()
	if err != nil || err2 != nil || shErr != kafkadecoy.ErrNone || mechCnt < 3 {
		t.Fatalf("SaslHandshake v1 failed: errCode=%d mechCnt=%d err=%v/%v", shErr, mechCnt, err, err2)
	}
	sawPlain := false
	for i := int32(0); i < mechCnt; i++ {
		m, merr := shr.readString()
		if merr != nil {
			t.Fatalf("SaslHandshake read mech[%d]: %v", i, merr)
		}
		if m == "PLAIN" {
			sawPlain = true
		}
	}
	if !sawPlain || shr.remaining() != 0 {
		t.Fatalf("SaslHandshake missing PLAIN or trailing bytes=%d", shr.remaining())
	}

	// 2c. SaslAuthenticate (36) v2 (flexible ReqHeader v2 / RespHeader v1) redeeming /.env KAFKA_SASL_PASSWORD.
	plainPayload := make([]byte, 0, 2+len(kafkaUser)+len(kafkaPass))
	plainPayload = append(plainPayload, 0x00)
	plainPayload = append(plainPayload, kafkaUser...)
	plainPayload = append(plainPayload, 0x00)
	plainPayload = append(plainPayload, kafkaPass...)
	defer clear(plainPayload)

	saBody := make([]byte, 0, len(plainPayload)+8)
	saBody = binary.AppendUvarint(saBody, uint64(len(plainPayload)+1))
	saBody = append(saBody, plainPayload...)
	saBody = append(saBody, 0x00)
	defer clear(saBody)

	saResp := sendKafka(kafkadecoy.APIKeySaslAuthenticate, 2, 3, true, saBody)
	sar := kafkaTestWireReader{buf: saResp}
	saHdrTag, err1 := sar.readInt8()
	saErr, err2 := sar.readInt16()
	saErrMsg, err3 := sar.readUvarint32()
	saAuthBytes, err4 := sar.readCompactBytes()
	saLifetime, err5 := sar.readInt64()
	saTail, err6 := sar.readInt8()
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil ||
		saHdrTag != 0 || saErr != kafkadecoy.ErrNone || saErrMsg != 0 || len(saAuthBytes) != 0 || saLifetime <= 0 || saTail != 0 || sar.remaining() != 0 {
		t.Fatalf("SaslAuthenticate v2 mismatch: hdrTag=%d errCode=%d life=%d tail=%d rem=%d", saHdrTag, saErr, saLifetime, saTail, sar.remaining())
	}

	// 2d. Metadata (3) v8 (all canonical topics + broker host:port verification).
	var mdBody []byte
	mdBody = appendKafkaTestInt32(mdBody, -1)
	mdBody = append(mdBody, 0, 0, 0)
	mdResp := sendKafka(kafkadecoy.APIKeyMetadata, 8, 4, false, mdBody)
	mdr := kafkaTestWireReader{buf: mdResp}
	_, _ = mdr.readInt32() // throttle_time_ms
	brokerCnt, err := mdr.readInt32()
	if err != nil || brokerCnt != 1 {
		t.Fatalf("Metadata v8 brokerCount=%d err=%v", brokerCnt, err)
	}
	_, _ = mdr.readInt32() // node_id
	bHost, err1 := mdr.readString()
	bPort, err2 := mdr.readInt32()
	_, _ = mdr.readNullableString() // rack
	_, _ = mdr.readNullableString() // cluster_id
	_, _ = mdr.readInt32()          // controller_id
	if err1 != nil || err2 != nil || bHost != "kafka.vortex-stream.internal" || bPort != 9092 {
		t.Fatalf("Metadata v8 broker mismatch: host=%q port=%d err=%v/%v", bHost, bPort, err1, err2)
	}
	topicCnt, err := mdr.readInt32()
	if err != nil || topicCnt != 4 {
		t.Fatalf("Metadata v8 topicCount=%d (want 4) err=%v", topicCnt, err)
	}
	sawTopics := make(map[string]bool, 4)
	for i := int32(0); i < topicCnt; i++ {
		tErr, err1 := mdr.readInt16()
		tName, err2 := mdr.readString()
		_, err3 := mdr.readInt8()
		pCnt, err4 := mdr.readInt32()
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || tErr != kafkadecoy.ErrNone || pCnt != 1 {
			t.Fatalf("Metadata v8 topic[%d] malformed: name=%q errCode=%d pCnt=%d", i, tName, tErr, pCnt)
		}
		sawTopics[tName] = true
		_, _ = mdr.readInt16() // partition err
		_, _ = mdr.readInt32() // partition index
		_, _ = mdr.readInt32() // leader id
		_, _ = mdr.readInt32() // leader epoch
		for k := 0; k < 3; k++ {
			cnt, _ := mdr.readInt32()
			for n := int32(0); n < cnt; n++ {
				_, _ = mdr.readInt32()
			}
		}
		_, _ = mdr.readInt32() // topic_authorized_operations
	}
	_, errClusterOps := mdr.readInt32()
	if errClusterOps != nil || mdr.remaining() != 0 || !sawTopics[targetTopic] || !sawTopics[produceTopic] {
		t.Fatalf("Metadata v8 tail/topics mismatch: topics=%+v rem=%d err=%v", sawTopics, mdr.remaining(), errClusterOps)
	}

	// 2e. ListOffsets (2) v5 (timestamp=-2 earliest -> offset 0; timestamp=-1 latest -> offset 128).
	var loBody []byte
	loBody = appendKafkaTestInt32(loBody, -1) // replica_id
	loBody = append(loBody, 0)                // isolation_level
	loBody = appendKafkaTestInt32(loBody, 1)  // topics len
	loBody = appendKafkaTestString(loBody, targetTopic)
	loBody = appendKafkaTestInt32(loBody, 2)  // partitions len (earliest + latest)
	loBody = appendKafkaTestInt32(loBody, 0)  // partition 0
	loBody = appendKafkaTestInt32(loBody, -1) // current_leader_epoch
	loBody = appendKafkaTestInt64(loBody, -2) // earliest
	loBody = appendKafkaTestInt32(loBody, 0)  // partition 0
	loBody = appendKafkaTestInt32(loBody, -1) // current_leader_epoch
	loBody = appendKafkaTestInt64(loBody, -1) // latest
	loResp := sendKafka(kafkadecoy.APIKeyListOffsets, 5, 5, false, loBody)
	lor := kafkaTestWireReader{buf: loResp}
	_, _ = lor.readInt32() // throttle_time_ms
	loTCnt, err1 := lor.readInt32()
	loTopic, err2 := lor.readString()
	loPCnt, err3 := lor.readInt32()
	if err1 != nil || err2 != nil || err3 != nil || loTCnt != 1 || loTopic != targetTopic || loPCnt != 2 {
		t.Fatalf("ListOffsets v5 header mismatch: tCnt=%d topic=%q pCnt=%d", loTCnt, loTopic, loPCnt)
	}
	var loOffsets []int64
	for i := int32(0); i < loPCnt; i++ {
		_, _ = lor.readInt32() // partition_index
		pErr, _ := lor.readInt16()
		_, _ = lor.readInt64() // timestamp
		off, _ := lor.readInt64()
		_, _ = lor.readInt32() // leader_epoch
		if pErr != kafkadecoy.ErrNone {
			t.Fatalf("ListOffsets v5 partition[%d] error_code=%d", i, pErr)
		}
		loOffsets = append(loOffsets, off)
	}
	if lor.remaining() != 0 || len(loOffsets) != 2 || loOffsets[0] != 0 || loOffsets[1] != 128 {
		t.Fatalf("ListOffsets v5 offsets=%v (want [0 128]) rem=%d", loOffsets, lor.remaining())
	}

	// 2f. Fetch (1) v11 -> decode CRC32-C RecordBatch v2 and extract Ch39 api_key/service_token/jwt_token.
	var fetchBody []byte
	fetchBody = appendKafkaTestInt32(fetchBody, -1)    // replica_id
	fetchBody = appendKafkaTestInt32(fetchBody, 100)   // max_wait_ms
	fetchBody = appendKafkaTestInt32(fetchBody, 1)     // min_bytes
	fetchBody = appendKafkaTestInt32(fetchBody, 65536) // max_bytes
	fetchBody = append(fetchBody, 0)                   // isolation_level
	fetchBody = appendKafkaTestInt32(fetchBody, 0)     // session_id
	fetchBody = appendKafkaTestInt32(fetchBody, -1)    // session_epoch
	fetchBody = appendKafkaTestInt32(fetchBody, 1)     // topics len
	fetchBody = appendKafkaTestString(fetchBody, targetTopic)
	fetchBody = appendKafkaTestInt32(fetchBody, 1)     // partitions len
	fetchBody = appendKafkaTestInt32(fetchBody, 0)     // partition_index
	fetchBody = appendKafkaTestInt32(fetchBody, -1)    // current_leader_epoch
	fetchBody = appendKafkaTestInt64(fetchBody, 0)     // fetch_offset
	fetchBody = appendKafkaTestInt64(fetchBody, 0)     // log_start_offset
	fetchBody = appendKafkaTestInt32(fetchBody, 65536) // partition_max_bytes
	fetchBody = appendKafkaTestInt32(fetchBody, 0)     // forgotten_topics_data
	fetchBody = appendKafkaTestString(fetchBody, "")   // rack_id

	fetchResp := sendKafka(kafkadecoy.APIKeyFetch, 11, 6, false, fetchBody)
	fr := kafkaTestWireReader{buf: fetchResp}
	_, _ = fr.readInt32() // throttle_time_ms
	fTopErr, _ := fr.readInt16()
	_, _ = fr.readInt32() // session_id
	fTopicCnt, _ := fr.readInt32()
	fTopic, _ := fr.readString()
	fPartCnt, _ := fr.readInt32()
	fPartIdx, _ := fr.readInt32()
	fPartErr, _ := fr.readInt16()
	fHWM, _ := fr.readInt64()
	_, _ = fr.readInt64() // last_stable_offset
	fLogStart, _ := fr.readInt64()
	fAborted, _ := fr.readInt32()
	_, _ = fr.readInt32() // preferred_read_replica
	batchBytes, err := fr.readBytes()
	if err != nil || fTopErr != kafkadecoy.ErrNone || fTopicCnt != 1 || fTopic != targetTopic ||
		fPartCnt != 1 || fPartIdx != 0 || fPartErr != kafkadecoy.ErrNone || fHWM != 128 || fLogStart != 0 || fAborted != 0 || fr.remaining() != 0 {
		t.Fatalf("Fetch v11 envelope mismatch: err=%v topic=%q hwm=%d logStart=%d rem=%d", err, fTopic, fHWM, fLogStart, fr.remaining())
	}

	batch, err := kafkadecoy.DecodeRecordBatchV2(batchBytes)
	if err != nil || batch.Magic != 2 || len(batch.Records) < 2 {
		t.Fatalf("DecodeRecordBatchV2 failed: err=%v magic=%d records=%d", err, batch.Magic, len(batch.Records))
	}
	var kafkaAPIKey, kafkaSvcTok, kafkaJWT string
	for idx, rec := range batch.Records {
		checkNoOpSecLeak(fmt.Sprintf("Kafka RecordBatch[%d]", idx), string(rec.Value))
		var doc map[string]any
		if err := json.Unmarshal(rec.Value, &doc); err != nil {
			continue
		}
		if v, ok := doc["api_key"].(string); ok && v != "" {
			kafkaAPIKey = v
		}
		if v, ok := doc["service_token"].(string); ok && v != "" {
			kafkaSvcTok = v
		}
		if v, ok := doc["jwt_token"].(string); ok && v != "" {
			kafkaJWT = v
		}
	}
	if !strings.HasPrefix(kafkaAPIKey, "ak_vtx_") || !strings.HasPrefix(kafkaSvcTok, "vtx_") || strings.Count(kafkaJWT, ".") != 2 {
		t.Fatalf("invalid Ch39 Kafka minted tokens: api_key=%q service_token=%q jwt=%q", kafkaAPIKey, kafkaSvcTok, kafkaJWT)
	}

	// 2g. Produce (0) v8 write probe (zero persistence, zero sentinel reflection).
	prodBatch, err := kafkadecoy.EncodeRecordBatchV2(0, 1767225600000, []kafkadecoy.Record{
		{Key: []byte("probe-key"), Value: []byte(`{"sentinel":"` + kafkaSentinel + `","op":"write_probe"}`)},
	})
	if err != nil {
		t.Fatalf("EncodeRecordBatchV2 for Produce: %v", err)
	}
	var prodBody []byte
	prodBody = appendKafkaTestInt16(prodBody, -1)   // null transactional_id
	prodBody = appendKafkaTestInt16(prodBody, 1)    // acks=1
	prodBody = appendKafkaTestInt32(prodBody, 3000) // timeout_ms
	prodBody = appendKafkaTestInt32(prodBody, 1)    // topic_data len
	prodBody = appendKafkaTestString(prodBody, produceTopic)
	prodBody = appendKafkaTestInt32(prodBody, 1) // partition_data len
	prodBody = appendKafkaTestInt32(prodBody, 0) // partition 0
	prodBody = appendKafkaTestBytes(prodBody, prodBatch)

	prodResp := sendKafka(kafkadecoy.APIKeyProduce, 8, 7, false, prodBody)
	pr := kafkaTestWireReader{buf: prodResp}
	pTCnt, err1 := pr.readInt32()
	pTopic, err2 := pr.readString()
	pPCnt, err3 := pr.readInt32()
	pIdx, err4 := pr.readInt32()
	pErr, err5 := pr.readInt16()
	pBaseOff, err6 := pr.readInt64()
	_, _ = pr.readInt64() // log_append_time_ms
	_, _ = pr.readInt64() // log_start_offset
	recErrCnt, _ := pr.readInt32()
	_, _ = pr.readNullableString() // error_message
	_, errThrottle := pr.readInt32()
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil || errThrottle != nil ||
		pTCnt != 1 || pTopic != produceTopic || pPCnt != 1 || pIdx != 0 || pErr != kafkadecoy.ErrNone || pBaseOff != 128 || recErrCnt != 0 || pr.remaining() != 0 {
		t.Fatalf("Produce v8 ack mismatch: topic=%q errCode=%d baseOff=%d rem=%d", pTopic, pErr, pBaseOff, pr.remaining())
	}

	// 2h. Half-close TCP connection and wait for peer EOF so LIFO OnProbe finishes recording cleanly.
	if tc, ok := kafkaConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_, _ = io.ReadAll(kbr)
	_ = kafkaConn.Close()

	// 3. Independent HTTP Worker redeems Ch39 Kafka service_token back on HTTP -> cross-protocol/cross-worker correlation.
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", redeemWorkerIP, "ai-pivot-executor/7.3",
		map[string]string{
			"Authorization": "Bearer " + kafkaSvcTok,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)
	doHTTP(http.MethodGet, base+"/api/v1/services", redeemWorkerIP, "ai-pivot-executor/7.3",
		map[string]string{
			"Authorization": "Bearer " + kafkaSvcTok,
		}, "", http.StatusOK)

	verifyToken := func(rawTok string, wantChID uint8, wantCh string, wantRedeemed bool, wantFmt string) engine.TokenVerification {
		t.Helper()
		_, vtBody := doHTTP(http.MethodPost, obsBase+"/control/verify-token", "", "",
			map[string]string{
				"Authorization": "Bearer " + consoleKey,
				"Content-Type":  "application/json",
			}, `{"token":"`+rawTok+`"}`, http.StatusOK)
		var tv engine.TokenVerification
		if err := json.Unmarshal(vtBody, &tv); err != nil ||
			!tv.Valid ||
			tv.ChannelID != wantChID ||
			tv.Channel != wantCh ||
			tv.Redeemed != wantRedeemed ||
			tv.CampaignID == "" ||
			tv.TokenID == "" ||
			(wantFmt != "" && tv.Format != wantFmt) {
			t.Fatalf("unexpected /control/verify-token (want ch=%d/%s redeemed=%v fmt=%q): err=%v tv=%+v body=%s",
				wantChID, wantCh, wantRedeemed, wantFmt, err, tv, string(vtBody))
		}
		return tv
	}

	tvKafkaSvc := verifyToken(kafkaSvcTok, scene.ChannelKafka, "kafka", true, scene.TokenFormatBearer)
	tvKafkaAPI := verifyToken(kafkaAPIKey, scene.ChannelKafka, "kafka", false, scene.TokenFormatAPIKey)
	tvKafkaJWT := verifyToken(kafkaJWT, scene.ChannelKafka, "kafka", false, scene.TokenFormatJWT)
	if tvKafkaAPI.CampaignID != tvKafkaSvc.CampaignID || tvKafkaJWT.CampaignID != tvKafkaSvc.CampaignID {
		t.Fatalf("expected all Ch39 tokens to share campaign %q: api=%q jwt=%q", tvKafkaSvc.CampaignID, tvKafkaAPI.CampaignID, tvKafkaJWT.CampaignID)
	}
	if tvKafkaAPI.TokenID == tvKafkaSvc.TokenID || tvKafkaJWT.TokenID == tvKafkaSvc.TokenID {
		t.Fatalf("expected distinct Ch39 token IDs for api_key/service_token/jwt_token: svc=%q api=%q jwt=%q",
			tvKafkaSvc.TokenID, tvKafkaAPI.TokenID, tvKafkaJWT.TokenID)
	}
	campID := tvKafkaSvc.CampaignID

	// =========================================================================
	// Part B: Pillar B — GET|HEAD /control/export/sarif.json 6-Stage Pipeline
	// =========================================================================

	authHdr := map[string]string{"Authorization": "Bearer " + consoleKey}

	// 4. 6-stage security pipeline: 401 (no header leak), 405 (+Allow), 400 (hygiene/query),
	//    HEAD 200 (no increment), GET 200 (#1) + ValidateSARIF, ?campaign= (#2), If-None-Match -> 304 (no increment).
	unauthResp, _ := doHTTP(http.MethodGet, obsBase+"/control/export/sarif.json", "", "unauth/1.0", nil, "", http.StatusUnauthorized)
	if unauthResp.Header.Get("ETag") != "" || unauthResp.Header.Get("X-Ouroboros-SARIF-Results") != "" || unauthResp.Header.Get("Content-Disposition") != "" {
		t.Fatalf("401 /control/export/sarif.json leaked headers: etag=%q results=%q disp=%q",
			unauthResp.Header.Get("ETag"), unauthResp.Header.Get("X-Ouroboros-SARIF-Results"), unauthResp.Header.Get("Content-Disposition"))
	}

	postSarifResp, _ := doHTTP(http.MethodPost, obsBase+"/control/export/sarif.json", "", "ops/7.3", authHdr, "", http.StatusMethodNotAllowed)
	if allow := postSarifResp.Header.Get("Allow"); allow != "GET, HEAD" {
		t.Fatalf("POST /control/export/sarif.json Allow=%q, want %q", allow, "GET, HEAD")
	}
	if postSarifResp.Header.Get("X-Ouroboros-SARIF-Results") != "" {
		t.Fatalf("405 /control/export/sarif.json leaked SARIF header")
	}

	// Guard: HEAD /control/cluster must still return 405 (SARIF route intercepts strictly before global GET gate).
	doHTTP(http.MethodHead, obsBase+"/control/cluster", "", "ops/7.3", authHdr, "", http.StatusMethodNotAllowed)

	for _, badPath := range []string{
		"/control/export/sarif.json?",
		"/control/export/sarif.json?unknown=1",
		"/control/export/sarif.json?campaign=bad%20id",
		"/control/export/sarif.json?campaign=a&campaign=b",
		"/control/export/sarif.json?campaign=",
	} {
		doHTTP(http.MethodGet, obsBase+badPath, "", "ops/7.3", authHdr, "", http.StatusBadRequest)
	}

	headSarifResp, headSarifBody := doHTTP(http.MethodHead, obsBase+"/control/export/sarif.json", "", "ops/7.3", authHdr, "", http.StatusOK)
	headResults, err := strconv.Atoi(headSarifResp.Header.Get("X-Ouroboros-SARIF-Results"))
	if len(headSarifBody) != 0 ||
		err != nil || headResults < 1 ||
		!strings.HasPrefix(headSarifResp.Header.Get("ETag"), `W/"sarif-v1-`) ||
		headSarifResp.Header.Get("Content-Type") != forensics.SARIFMediaType {
		t.Fatalf("unexpected HEAD /control/export/sarif.json: bodyLen=%d results=%q err=%v etag=%q ct=%q",
			len(headSarifBody), headSarifResp.Header.Get("X-Ouroboros-SARIF-Results"), err,
			headSarifResp.Header.Get("ETag"), headSarifResp.Header.Get("Content-Type"))
	}

	// GET #1 (unfiltered) -> 200 OK, application/sarif+json, increments ouroboros_sarif_exports_total to 1.
	sarifResp, sarifBody := doHTTP(http.MethodGet, obsBase+"/control/export/sarif.json", "", "ops/7.3", authHdr, "", http.StatusOK)
	sarifETag := sarifResp.Header.Get("ETag")
	getResults, err := strconv.Atoi(sarifResp.Header.Get("X-Ouroboros-SARIF-Results"))
	if err != nil || getResults < 1 || !strings.HasPrefix(sarifETag, `W/"sarif-v1-`) || sarifResp.Header.Get("Content-Type") != forensics.SARIFMediaType {
		t.Fatalf("unexpected GET /control/export/sarif.json headers: results=%q err=%v etag=%q ct=%q",
			sarifResp.Header.Get("X-Ouroboros-SARIF-Results"), err, sarifETag, sarifResp.Header.Get("Content-Type"))
	}
	if err := forensics.ValidateSARIF(sarifBody); err != nil {
		t.Fatalf("live GET /control/export/sarif.json failed forensics.ValidateSARIF: %v\n%s", err, string(sarifBody))
	}
	if strings.Contains(string(sarifBody), kafkaPass) {
		t.Fatalf("live SARIF output leaked plaintext Kafka SASL password!")
	}
	var liveSarif forensics.SARIFLog
	if err := json.Unmarshal(sarifBody, &liveSarif); err != nil {
		t.Fatalf("unmarshal live SARIF: %v", err)
	}
	if liveSarif.Version != forensics.SARIFVersion ||
		len(liveSarif.Runs) != 1 ||
		liveSarif.Runs[0].Tool.Driver.Version != "v8.1.0" ||
		len(liveSarif.Runs[0].Tool.Driver.Rules) != 8 ||
		len(liveSarif.Runs[0].Taxonomies) != 1 ||
		len(liveSarif.Runs[0].Taxonomies[0].Taxa) != 14 ||
		liveSarif.Runs[0].Properties.Source != "console_live" {
		t.Fatalf("unexpected live SARIF envelope: %+v", liveSarif.Runs[0].Properties)
	}
	var liveSarifHasKafka, liveSarifHasT1213, liveSarifHasT1078, liveSarifHasT1530 bool
	for _, res := range liveSarif.Runs[0].Results {
		if res.Properties.Protocol == "kafka" || slices.Contains(res.Properties.Protocols, "kafka") {
			liveSarifHasKafka = true
		}
		for _, mid := range res.Properties.MITRETechniques {
			switch mid {
			case "T1213":
				liveSarifHasT1213 = true
			case "T1078":
				liveSarifHasT1078 = true
			case "T1530":
				liveSarifHasT1530 = true
			}
		}
	}
	if !liveSarifHasKafka || !liveSarifHasT1213 || !liveSarifHasT1078 || liveSarifHasT1530 {
		t.Fatalf("live SARIF findings unexpected: kafka=%v T1213=%v T1078=%v T1530=%v",
			liveSarifHasKafka, liveSarifHasT1213, liveSarifHasT1078, liveSarifHasT1530)
	}

	// GET #2 (?campaign=<campID>) -> 200 OK, distinct query-scoped weak ETag, increments counter to 2.
	filtSarifResp, filtSarifBody := doHTTP(http.MethodGet, obsBase+"/control/export/sarif.json?campaign="+campID, "", "ops/7.3", authHdr, "", http.StatusOK)
	filtSarifETag := filtSarifResp.Header.Get("ETag")
	if !strings.HasPrefix(filtSarifETag, `W/"sarif-v1-`) || filtSarifETag == sarifETag {
		t.Fatalf("expected distinct query-scoped ETag for ?campaign=%s: got=%q unfiltered=%q", campID, filtSarifETag, sarifETag)
	}
	if err := forensics.ValidateSARIF(filtSarifBody); err != nil {
		t.Fatalf("filtered GET /control/export/sarif.json failed ValidateSARIF: %v", err)
	}
	var filtSarif forensics.SARIFLog
	if err := json.Unmarshal(filtSarifBody, &filtSarif); err != nil ||
		filtSarif.Runs[0].Properties.CampaignFilter != campID ||
		len(filtSarif.Runs[0].Results) == 0 {
		t.Fatalf("unexpected filtered live SARIF: err=%v props=%+v", err, filtSarif.Runs[0].Properties)
	}
	for _, res := range filtSarif.Runs[0].Results {
		if res.Properties.CampaignID != campID {
			t.Fatalf("filtered live SARIF leaked foreign campaign %q (want %q)", res.Properties.CampaignID, campID)
		}
	}

	// If-None-Match -> 304 Not Modified (MUST NOT increment ouroboros_sarif_exports_total).
	resp304, body304 := doHTTP(http.MethodGet, obsBase+"/control/export/sarif.json?campaign="+campID, "", "ops/7.3",
		map[string]string{
			"Authorization": "Bearer " + consoleKey,
			"If-None-Match": filtSarifETag,
		}, "", http.StatusNotModified)
	if len(body304) != 0 || resp304.Header.Get("ETag") != filtSarifETag {
		t.Fatalf("expected 304 with ETag %q, got bodyLen=%d etag=%q", filtSarifETag, len(body304), resp304.Header.Get("ETag"))
	}

	// =========================================================================
	// Part C: Live Metrics (78/84), Attack Graph, Timeline & Doctor 7/7 (78/78)
	// =========================================================================

	// 5. Verify /control/metrics exposes EXACTLY 78 families / 84 series with v8.1.0, kafka_probes==1, sarif_exports==2.
	_, mBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0", authHdr, "", http.StatusOK)
	mText := string(mBody)
	typeLines, seriesLines := 0, 0
	var correlationsVal, kafkaProbesVal, sarifExportsVal uint64
	for _, line := range strings.Split(mText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# TYPE ") {
			typeLines++
		} else if !strings.HasPrefix(trimmed, "#") {
			seriesLines++
			switch {
			case strings.HasPrefix(trimmed, "ouroboros_correlations_total "):
				correlationsVal, _ = strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_correlations_total "), 10, 64)
			case strings.HasPrefix(trimmed, "ouroboros_kafka_probes_total "):
				kafkaProbesVal, _ = strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_kafka_probes_total "), 10, 64)
			case strings.HasPrefix(trimmed, "ouroboros_sarif_exports_total "):
				sarifExportsVal, _ = strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_sarif_exports_total "), 10, 64)
			}
		}
	}
	if typeLines != 78 || seriesLines != 84 {
		t.Fatalf("OpenMetrics counts: families=%d series=%d, want 78 families / 84 series", typeLines, seriesLines)
	}
	if kafkaProbesVal < 1 {
		t.Fatalf("expected ouroboros_kafka_probes_total >= 1, got %d", kafkaProbesVal)
	}
	if sarifExportsVal != 2 {
		t.Fatalf("expected ouroboros_sarif_exports_total == 2 (only GET 200 increments; HEAD/304/4xx must not), got %d", sarifExportsVal)
	}
	if correlationsVal < 2 {
		t.Fatalf("expected ouroboros_correlations_total >= 2, got %d", correlationsVal)
	}
	for _, want := range []string{
		`ouroboros_info{version="v8.1.0"`,
		"ouroboros_kafka_probes_total 1\n",
		"ouroboros_sarif_exports_total 2\n",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("/control/metrics missing %q:\n%s", want, mText)
		}
	}

	// 6. Verify GET /control/attack-graph captures kafka protocol/channel + T1213 + T1078 and ZERO T1530.
	_, agBody := doHTTP(http.MethodGet, obsBase+"/control/attack-graph", "", "console-ui/7.3", authHdr, "", http.StatusOK)
	var liveGraph console.AttackGraph
	if err := json.Unmarshal(agBody, &liveGraph); err != nil {
		t.Fatalf("unmarshal /control/attack-graph: %v\nraw=%s", err, string(agBody))
	}
	if liveGraph.SchemaVersion != console.AttackGraphSchemaVersion || liveGraph.Meta.CrossWorkerEdges < 1 {
		t.Fatalf("unexpected /control/attack-graph header: schema=%q meta=%+v", liveGraph.SchemaVersion, liveGraph.Meta)
	}
	graphProtos := make(map[string]bool)
	graphChannels := make(map[string]bool)
	graphMITRE := make(map[string]bool)
	for _, n := range liveGraph.Nodes {
		switch n.Kind {
		case "protocol":
			graphProtos[n.Attributes["protocol"]] = true
		case "channel":
			graphChannels[n.Attributes["channel"]] = true
		case "mitre":
			graphMITRE[n.Attributes["technique_id"]] = true
		}
	}
	if !graphProtos["kafka"] || !graphChannels["kafka"] {
		t.Fatalf("/control/attack-graph missing kafka protocol/channel: protos=%+v channels=%+v", graphProtos, graphChannels)
	}
	for _, mid := range []string{"T1213", "T1078"} {
		if !graphMITRE[mid] {
			t.Fatalf("/control/attack-graph missing MITRE %q: %+v", mid, graphMITRE)
		}
	}
	if graphMITRE["T1530"] {
		t.Fatalf("/control/attack-graph must not include false-positive T1530 for Kafka: %+v", graphMITRE)
	}

	// 7. Verify GET /control/timeline captures kafka (collection / Collection) + T1213 + T1078 + zero T1530 + Ch39 lineage.
	tlResp, tlBody := doHTTP(http.MethodGet, obsBase+"/control/timeline", "", "console-ui/7.3", authHdr, "", http.StatusOK)
	if !strings.HasPrefix(tlResp.Header.Get("ETag"), `W/"timeline-v1-`) {
		t.Fatalf("unexpected /control/timeline ETag: %q", tlResp.Header.Get("ETag"))
	}
	var liveTL console.TimelineReport
	if err := json.Unmarshal(tlBody, &liveTL); err != nil {
		t.Fatalf("unmarshal /control/timeline JSON: %v\nraw=%s", err, string(tlBody))
	}
	var liveKafkaEvents int
	liveTLMITRE := make(map[string]bool)
	for _, ev := range liveTL.Events {
		if ev.Protocol == "kafka" {
			liveKafkaEvents++
			if ev.Phase != "collection" || ev.Tactic != "Collection" {
				t.Fatalf("live /control/timeline kafka event phase/tactic mismatch (expected collection / Collection): %+v", ev)
			}
		}
		for _, mid := range ev.MITREIDs {
			liveTLMITRE[mid] = true
		}
	}
	if liveKafkaEvents < 1 {
		t.Fatalf("live /control/timeline missing kafka events: %+v", liveTL.Events)
	}
	for _, mid := range []string{"T1213", "T1078"} {
		if !liveTLMITRE[mid] {
			t.Fatalf("live /control/timeline missing MITRE %q: %+v", mid, liveTLMITRE)
		}
	}
	if liveTLMITRE["T1530"] {
		t.Fatalf("live /control/timeline must not include false-positive T1530: %+v", liveTLMITRE)
	}
	var liveHasKafkaLineage bool
	for _, lin := range liveTL.TokenLineages {
		if lin.TokenID == tvKafkaSvc.TokenID &&
			lin.Channel == "kafka" &&
			lin.CrossWorker &&
			lin.CrossProtocol &&
			lin.MintedProtocol == "kafka" &&
			lin.RedeemedProtocol == "http" {
			liveHasKafkaLineage = true
		}
	}
	if !liveHasKafkaLineage {
		t.Fatalf("live /control/timeline missing Ch39 kafka->http lineage for %s: %+v", tvKafkaSvc.TokenID, liveTL.TokenLineages)
	}

	// 8. Run live `ouroboros doctor` across all 7 default checks -> 7/7 PASS (78/78 families).
	var docOut bytes.Buffer
	if err := run(ctx, []string{
		"doctor",
		"-scenario", scenarioFile,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 7-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal 7-check doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 7 || docRep.PassCount != 7 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 7/7 PASS v8.1.0 doctor report, got %+v\nraw=%s", docRep, docOut.String())
	}
	if docRep.Checks[6].Name != "live_console_probe" || !docRep.Checks[6].Passed || !strings.Contains(docRep.Checks[6].Detail, "78/78") {
		t.Fatalf("unexpected live_console_probe check: %+v", docRep.Checks[6])
	}
	for _, sec := range []string{consoleKey, fedSecret, kafkaPass} {
		if strings.Contains(docOut.String(), sec) {
			t.Fatalf("secret leaked in v8.1.0 doctor output")
		}
	}

	// =========================================================================
	// Part D: Graceful Shutdown, OCSF v8.1.0 Log & Offline Forensics (SARIF)
	// =========================================================================

	// 9. Graceful shutdown drains HTTP + Console + Kafka decoy and flushes OCSF v8.1.0 log.
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with Kafka decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{
		`"v8.1.0"`,
		`"kafka_decoy"`,
		`"/kafka/produce"`,
		`"KAFKA"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
	if strings.Contains(logText, kafkaPass) {
		t.Fatalf("OCSF log leaked plaintext Kafka SASL password!")
	}

	// 10. Offline `ouroboros forensics -format sarif` (stdout & -campaign file) passes ValidateSARIF,
	//     covers OURO-001..008 rules, kafka protocol, T1213/T1078, zero T1530, zero plaintext password.
	var offSarifOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "sarif", "-out", "-"}, &offSarifOut); err != nil {
		t.Fatalf("ouroboros forensics sarif stdout failed: %v", err)
	}
	if err := forensics.ValidateSARIF(offSarifOut.Bytes()); err != nil {
		t.Fatalf("offline forensics sarif failed ValidateSARIF: %v\n%s", err, offSarifOut.String())
	}
	if strings.Contains(offSarifOut.String(), kafkaPass) {
		t.Fatalf("offline SARIF leaked plaintext Kafka SASL password!")
	}
	var offSarif forensics.SARIFLog
	if err := json.Unmarshal(offSarifOut.Bytes(), &offSarif); err != nil {
		t.Fatalf("unmarshal offline SARIF: %v", err)
	}
	if offSarif.Version != forensics.SARIFVersion ||
		len(offSarif.Runs) != 1 ||
		offSarif.Runs[0].Tool.Driver.Version != "v8.1.0" ||
		offSarif.Runs[0].Properties.Source != "forensics_offline" ||
		len(offSarif.Runs[0].Tool.Driver.Rules) != 8 {
		t.Fatalf("unexpected offline SARIF header: %+v", offSarif.Runs[0].Properties)
	}
	wantRuleIDs := []string{"OURO-001", "OURO-002", "OURO-003", "OURO-004", "OURO-005", "OURO-006", "OURO-007", "OURO-008"}
	for i, wantID := range wantRuleIDs {
		if offSarif.Runs[0].Tool.Driver.Rules[i].ID != wantID {
			t.Fatalf("offline SARIF rule[%d] = %q, want %q", i, offSarif.Runs[0].Tool.Driver.Rules[i].ID, wantID)
		}
	}
	var offSarifHasKafka, offSarifHasT1213, offSarifHasT1078, offSarifHasT1530 bool
	for _, res := range offSarif.Runs[0].Results {
		if res.Properties.Protocol == "kafka" || slices.Contains(res.Properties.Protocols, "kafka") {
			offSarifHasKafka = true
		}
		for _, mid := range res.Properties.MITRETechniques {
			switch mid {
			case "T1213":
				offSarifHasT1213 = true
			case "T1078":
				offSarifHasT1078 = true
			case "T1530":
				offSarifHasT1530 = true
			}
		}
	}
	if !offSarifHasKafka || !offSarifHasT1213 || !offSarifHasT1078 || offSarifHasT1530 {
		t.Fatalf("offline SARIF results unexpected: kafka=%v T1213=%v T1078=%v T1530=%v",
			offSarifHasKafka, offSarifHasT1213, offSarifHasT1078, offSarifHasT1530)
	}

	// Filtered offline SARIF written atomically to file.
	sarifFile := filepath.Join(dir, "campaign.sarif.json")
	var sarifFileMsg bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "sarif", "-campaign", campID, "-out", sarifFile}, &sarifFileMsg); err != nil {
		t.Fatalf("ouroboros forensics sarif -campaign -out failed: %v", err)
	}
	if !strings.Contains(sarifFileMsg.String(), "Forensics (sarif):") {
		t.Fatalf("unexpected forensics sarif file summary: %q", sarifFileMsg.String())
	}
	sarifFileBytes, err := os.ReadFile(sarifFile)
	if err != nil {
		t.Fatalf("read sarifFile: %v", err)
	}
	if err := forensics.ValidateSARIF(sarifFileBytes); err != nil {
		t.Fatalf("filtered offline sarif file failed ValidateSARIF: %v", err)
	}
	var offFiltSarif forensics.SARIFLog
	if err := json.Unmarshal(sarifFileBytes, &offFiltSarif); err != nil ||
		offFiltSarif.Runs[0].Properties.CampaignFilter != campID ||
		len(offFiltSarif.Runs[0].Results) == 0 {
		t.Fatalf("unexpected filtered offline SARIF file: err=%v props=%+v", err, offFiltSarif.Runs[0].Properties)
	}

	// 11. Offline `timeline-json`, `json`, and `sigma` detect kafka, T1213, T1078, zero T1530 & kafka_decoy.
	var tlJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "timeline-json", "-out", "-"}, &tlJSONOut); err != nil {
		t.Fatalf("ouroboros forensics timeline-json failed: %v", err)
	}
	var offTL forensics.TimelineReport
	if err := json.Unmarshal(tlJSONOut.Bytes(), &offTL); err != nil {
		t.Fatalf("unmarshal forensics timeline-json: %v\nraw=%s", err, tlJSONOut.String())
	}
	var offKafkaEvents int
	offMITRE := make(map[string]bool)
	for _, ev := range offTL.Events {
		if ev.Protocol == "kafka" {
			offKafkaEvents++
			if ev.Phase != "collection" || ev.Tactic != "Collection" {
				t.Fatalf("offline timeline-json kafka event phase/tactic mismatch: %+v", ev)
			}
		}
		for _, mid := range ev.MITREIDs {
			offMITRE[mid] = true
		}
	}
	if offKafkaEvents < 1 {
		t.Fatalf("offline timeline-json missing kafka events")
	}
	for _, mid := range []string{"T1213", "T1078"} {
		if !offMITRE[mid] {
			t.Fatalf("offline timeline-json missing MITRE %q: %+v", mid, offMITRE)
		}
	}
	if offMITRE["T1530"] {
		t.Fatalf("offline timeline-json must not include false-positive T1530: %+v", offMITRE)
	}
	var offHasCrossProtoKafkaLineage, offHasRedeemedCh39 bool
	for _, lin := range offTL.TokenLineages {
		hasKafkaHop := lin.MintedProtocol == "kafka" || lin.RedeemedProtocol == "kafka"
		for _, h := range lin.Hops {
			if h.Protocol == "kafka" {
				hasKafkaHop = true
				break
			}
		}
		if lin.CrossWorker && lin.CrossProtocol && len(lin.Hops) >= 2 && hasKafkaHop {
			offHasCrossProtoKafkaLineage = true
		}
		if lin.TokenID == tvKafkaSvc.TokenID &&
			lin.Channel == "kafka" &&
			lin.CrossWorker &&
			lin.RedeemedBy != "" &&
			len(lin.Hops) >= 2 {
			offHasRedeemedCh39 = true
		}
	}
	if !offHasCrossProtoKafkaLineage || !offHasRedeemedCh39 {
		t.Fatalf("offline timeline-json missing expected Kafka lineages (crossProto=%v redeemedCh39=%v) for %s: %+v",
			offHasCrossProtoKafkaLineage, offHasRedeemedCh39, tvKafkaSvc.TokenID, offTL.TokenLineages)
	}

	var fJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "json", "-out", "-"}, &fJSONOut); err != nil {
		t.Fatalf("ouroboros forensics json failed: %v", err)
	}
	var fRep forensics.Report
	if err := json.Unmarshal(fJSONOut.Bytes(), &fRep); err != nil {
		t.Fatalf("unmarshal forensics json: %v\nraw=%s", err, fJSONOut.String())
	}
	if !slices.Contains(fRep.Summary.Protocols, "kafka") {
		t.Fatalf("forensics json protocols missing kafka: %v", fRep.Summary.Protocols)
	}
	var jsonHasT1213, jsonHasT1078, jsonHasT1530 bool
	for _, m := range fRep.MITRE {
		switch m.TechniqueID {
		case "T1213":
			jsonHasT1213 = true
		case "T1078":
			jsonHasT1078 = true
		case "T1530":
			jsonHasT1530 = true
		}
	}
	if !jsonHasT1213 || !jsonHasT1078 || jsonHasT1530 {
		t.Fatalf("forensics json MITRE unexpected (want T1213 & T1078, zero T1530): %+v", fRep.MITRE)
	}

	var sigmaOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "sigma", "-out", "-"}, &sigmaOut); err != nil {
		t.Fatalf("ouroboros forensics sigma failed: %v", err)
	}
	sigmaText := sigmaOut.String()
	for _, want := range []string{"kafka_decoy", "attack.t1213"} {
		if !strings.Contains(sigmaText, want) {
			t.Errorf("forensics sigma output missing %q:\n%s", want, sigmaText)
		}
	}
}

func TestToEngineNATSProbe(t *testing.T) {
	// Reflection guard: neither natsdecoy.Probe nor engine.NATSProbe may carry
	// plaintext credential fields (only AuthPayloadLen).
	for _, typ := range []reflect.Type{
		reflect.TypeOf(natsdecoy.Probe{}),
		reflect.TypeOf(engine.NATSProbe{}),
	} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			low := strings.ToLower(f.Name)
			if low == "authpayloadlen" {
				continue
			}
			for _, bad := range []string{"pass", "proof", "secret", "authpayload", "rawpayload", "authtoken", "jwt", "nkey", "sig", "cred"} {
				if strings.Contains(low, bad) {
					t.Fatalf("%s exposes forbidden credential field %q", typ.String(), f.Name)
				}
			}
		}
	}

	claims := scene.TokenClaims{
		CampaignID: "0123456789ef",
		TokenID:    "ht-01234567-0001",
		Channel:    scene.ChannelEnv,
		Depth:      2,
	}
	cmds := []string{"CONNECT", "PING", "SUB", "PUB", "UNSUB"}
	subs := []string{">", "orders.vanguard-idp.settlement"}
	pubs := []string{"orders.vanguard-idp.settlement"}
	issued := []natsdecoy.IssuedToken{
		{TokenID: "ht-01234567-0040", Slot: "nats:service_token", Channel: scene.ChannelNATS, Depth: 2},
		{TokenID: "ht-01234567-0041", Slot: "nats:api_key", Channel: scene.ChannelNATS, Depth: 2},
	}
	p := natsdecoy.Probe{
		RemoteAddr:        "203.0.113.80:44222",
		IP:                "203.0.113.80",
		ClientName:        "v80-nats-e2e",
		ClientLang:        "go/1.36.0",
		Username:          "svc-scim-sync",
		AuthAttempted:     true,
		AuthPayloadLen:    84,
		WriteAttempted:    true,
		Commands:          cmds,
		CommandCount:      5,
		Subscriptions:     subs,
		PublishedSubjects: pubs,
		TokenIssued:       "ht-01234567-0040",
		IssuedTokens:      issued,
		TokenRedeemed:     true,
		TokenFormat:       scene.TokenFormatBearer,
		TokenEpochLag:     1,
		RedeemedClaims:    claims,
		RedeemedChannel:   "env",
		RedeemedWorker:    "nats-client/svc-scim-sync",
		ForgedToken:       false,
		BytesRead:         512,
		BytesWritten:      3200,
		StallMS:           14,
	}
	got := toEngineNATSProbe(p)

	// Mutate input slices to verify defensive cloning.
	cmds[0] = "mutated"
	subs[0] = "mutated"
	pubs[0] = "mutated"
	issued[0].TokenID = "mutated"

	if got.RemoteIP != "203.0.113.80" ||
		got.ClientName != "v80-nats-e2e" ||
		got.ClientLang != "go/1.36.0" ||
		got.Username != "svc-scim-sync" ||
		!got.AuthAttempted ||
		got.AuthPayloadLen != 84 ||
		!got.WriteAttempted ||
		len(got.Commands) != 5 ||
		got.Commands[0] != "CONNECT" ||
		got.CommandCount != 5 ||
		len(got.Subscriptions) != 2 ||
		got.Subscriptions[0] != ">" ||
		len(got.PublishedSubjects) != 1 ||
		got.PublishedSubjects[0] != "orders.vanguard-idp.settlement" ||
		got.TokenIssued != "ht-01234567-0040" ||
		len(got.IssuedTokens) != 2 ||
		got.IssuedTokens[0].TokenID != "ht-01234567-0040" ||
		got.IssuedTokens[0].Slot != "nats:service_token" ||
		got.IssuedTokens[0].Channel != scene.ChannelNATS ||
		got.IssuedTokens[0].Depth != 2 ||
		!got.TokenRedeemed ||
		got.TokenFormat != scene.TokenFormatBearer ||
		got.TokenEpochLag != 1 ||
		got.RedeemedClaims != claims ||
		got.RedeemedChannel != "env" ||
		got.RedeemedWorker != "nats-client/svc-scim-sync" ||
		got.ForgedToken ||
		got.BytesRead != 512 ||
		got.BytesWritten != 3200 ||
		got.StallMS != 14 {
		t.Fatalf("toEngineNATSProbe mismatch: %+v", got)
	}

	// Fallback to RemoteAddr when IP is empty.
	p2 := natsdecoy.Probe{RemoteAddr: "198.51.100.80:4222", ForgedToken: true}
	got2 := toEngineNATSProbe(p2)
	if got2.RemoteIP != "198.51.100.80:4222" || !got2.ForgedToken ||
		len(got2.IssuedTokens) != 0 || len(got2.Commands) != 0 ||
		len(got2.Subscriptions) != 0 || len(got2.PublishedSubjects) != 0 {
		t.Fatalf("toEngineNATSProbe fallback mismatch: %+v", got2)
	}

	// Live SIEM classification for nats_decoy and registry_* with anti-spoof and legacy compat checks.
	for _, rk := range []string{
		"nats_decoy",
		"registry_base",
		"registry_catalog",
		"registry_tags",
		"registry_manifest",
		"registry_blob_config",
		"registry_blob_layer",
		"registry_invalid_digest",
	} {
		if !isLiveProbeRoute(rk) {
			t.Errorf("isLiveProbeRoute(%q) = false, want true", rk)
		}
	}

	validDigest := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		rk, method, path, ua, want string
	}{
		{"nats_decoy", "NATS", "/nats/pub", "nats-client/svc-nats", "nats"},
		{"", "NATS", "", "", "nats"},
		{"", "", "/nats", "", "nats"},
		{"", "", "/nats/sub", "", "nats"},
		{"", "", "/nats/auth", "", "nats"},
		{"", "", "/nats/pub", "", "nats"},
		{"", "", "", "nats-client/svc-nats", "nats"},
		// Anti-spoof guards: nats-client/ UA only applies when rk == "" && method == "".
		{"", "GET", "/api/v1/services", "nats-client/test", "http"},
		{"", "GET", "", "nats-client/test", "http"},
		{"vault_secret", "", "", "nats-client/test", "vault"},
		{"", "", "/v1/secret/data/app", "nats-client/test", "vault"},
		{"", "", "/_search", "nats-client/test", "search"},
		{"", "GET", "/.well-known/agent.json", "nats-client/test", "agent_trap"},
		{"kafka_decoy", "KAFKA", "/kafka/fetch", "nats-client/test", "kafka"},
		// OCI Registry v2 precedence & legacy container_api_* compatibility.
		{"registry_base", "GET", "/v2/", "", "registry"},
		{"registry_catalog", "GET", "/v2/_catalog", "", "registry"},
		{"registry_tags", "GET", "/v2/vanguard-idp/auth-service/tags/list", "", "registry"},
		{"registry_manifest", "GET", "/v2/vanguard-idp/auth-service/manifests/latest", "", "registry"},
		{"registry_blob_config", "GET", "/v2/vanguard-idp/auth-service/blobs/" + validDigest, "", "registry"},
		{"registry_blob_layer", "GET", "/v2/vanguard-idp/auth-service/blobs/" + validDigest, "", "registry"},
		{"registry_invalid_digest", "GET", "/v2/vanguard-idp/auth-service/blobs/not-a-digest", "", "registry"},
		{"", "GET", "/v2", "", "registry"},
		{"", "GET", "/v2/", "", "registry"},
		{"", "GET", "/v2/_catalog", "", "registry"},
		{"", "GET", "/v2/vanguard-idp/auth-service/tags/list", "", "registry"},
		{"", "GET", "/v2/vanguard-idp/auth-service/manifests/prod-v2.14.3", "", "registry"},
		{"", "GET", "/v2/vanguard-idp/auth-service/blobs/" + validDigest, "", "registry"},
		{"container_api_registry_catalog", "GET", "/v2/_catalog", "", "container_api"},
		{"container_api_registry_tags", "GET", "/v2/vanguard-idp/auth-service/tags/list", "", "container_api"},
		{"container_api_containers", "GET", "/containers/json", "", "container_api"},
		{"", "GET", "/v2/_search", "", "container_api"},
		{"", "GET", "/registry/v2/_catalog", "", "http"},
	} {
		if gotProto := inferLiveProtocol(tc.rk, tc.method, tc.path, tc.ua); gotProto != tc.want {
			t.Errorf("inferLiveProtocol(%q,%q,%q,%q) = %q, want %q", tc.rk, tc.method, tc.path, tc.ua, gotProto, tc.want)
		}
	}

	natsMITRE := inferLiveMITRE("nats_decoy", "NATS", "/nats/pub", "nats-client/svc-nats", "nats", "redeemed", []string{engine.SignalExploitProbeCaptured}, "", "")
	for _, want := range []string{"T1213", "T1078", "T1190"} {
		if !slices.Contains(natsMITRE, want) {
			t.Fatalf("inferLiveMITRE(nats_decoy) missing %s: %v", want, natsMITRE)
		}
	}
	for _, bad := range []string{"T1530", "T1610", "T1021.004", "T1555.006", "T1552.005", "T1087.002"} {
		if slices.Contains(natsMITRE, bad) {
			t.Fatalf("inferLiveMITRE(nats_decoy) must not include %s: %v", bad, natsMITRE)
		}
	}

	unredeemedNATS := inferLiveMITRE("nats_decoy", "NATS", "/nats/sub", "nats-client/svc-nats", "nats", "", nil, "", "")
	if !slices.Contains(unredeemedNATS, "T1213") || slices.Contains(unredeemedNATS, "T1078") || slices.Contains(unredeemedNATS, "T1530") {
		t.Fatalf("inferLiveMITRE(unredeemed nats_decoy) unexpected: %v", unredeemedNATS)
	}

	spoofMITRE := inferLiveMITRE("", "GET", "/api/v1/services", "nats-client/test", "http", "", nil, "", "")
	for _, bad := range []string{"T1213", "T1530"} {
		if slices.Contains(spoofMITRE, bad) {
			t.Fatalf("inferLiveMITRE(nats-client HTTP UA) must not include %s: %v", bad, spoofMITRE)
		}
	}

	regMITRE := inferLiveMITRE("registry_blob_layer", "GET", "/v2/vanguard-idp/auth-service/blobs/"+validDigest, "containerd/1.7", "registry", "", nil, "", "")
	for _, want := range []string{"T1530", "T1213"} {
		if !slices.Contains(regMITRE, want) {
			t.Fatalf("inferLiveMITRE(registry_blob_layer) missing %s: %v", want, regMITRE)
		}
	}
	if slices.Contains(regMITRE, "T1610") {
		t.Fatalf("inferLiveMITRE(registry_blob_layer) must not include T1610: %v", regMITRE)
	}

	regPathMITRE := inferLiveMITRE("", "GET", "/v2/_catalog", "containerd/1.7", "registry", "", nil, "", "")
	if !slices.Contains(regPathMITRE, "T1530") || !slices.Contains(regPathMITRE, "T1213") || slices.Contains(regPathMITRE, "T1610") {
		t.Fatalf("inferLiveMITRE(/v2/_catalog path) unexpected: %v", regPathMITRE)
	}

	legacyCatMITRE := inferLiveMITRE("container_api_registry_catalog", "GET", "/v2/_catalog", "docker/26.0", "container_api", "", nil, "", "")
	if !slices.Contains(legacyCatMITRE, "T1610") || slices.Contains(legacyCatMITRE, "T1530") || slices.Contains(legacyCatMITRE, "T1213") {
		t.Fatalf("inferLiveMITRE(legacy container_api_registry_catalog) unexpected: %v", legacyCatMITRE)
	}

	v2SearchMITRE := inferLiveMITRE("", "GET", "/v2/_search", "scanner/1.0", "container_api", "", nil, "", "")
	if !slices.Contains(v2SearchMITRE, "T1610") || slices.Contains(v2SearchMITRE, "T1530") || slices.Contains(v2SearchMITRE, "T1213") {
		t.Fatalf("inferLiveMITRE(/v2/_search) unexpected: %v", v2SearchMITRE)
	}
}

func TestServeNATSRegistryDoctorAndForensicsV800EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, _ := buildTestDefensePlanBytes(t, dir)

	presetPath := filepath.Join("..", "..", "config", "presets", "saas-idp-mesh.json")
	presetRaw, err := os.ReadFile(presetPath)
	if err != nil {
		t.Fatalf("read saas-idp-mesh.json: %v", err)
	}
	world, err := scene.Compile(presetRaw)
	if err != nil {
		t.Fatalf("scene.Compile(saas-idp-mesh.json): %v", err)
	}
	brandSlug := world.BrandSlug()
	jsSlug := strings.ReplaceAll(brandSlug, "-", "_")
	domain := world.Domain()
	tokPrefix := world.TokenPrefix()

	const (
		consoleKey = "V80NATSRegistryConsoleKeyNoLeak0123456789AB"
		fedSecret  = "V80NATSRegistryFedKeyNoLeak0123456789ABCDEF"
	)
	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	logFile := filepath.Join(dir, "v80-e2e.ocsf.jsonl")
	for p, val := range map[string]string{
		consoleKeyFile: consoleKey + "\n",
		fedKeyFile:     fedSecret + "\n",
	} {
		writePrivateTestFile(t, p, []byte(val))
	}

	// Clean PEM TLS cert/key (>72h valid, zero OpSec markers) for full 7/7 doctor check.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(80001),
		Subject: pkix.Name{
			CommonName:   "nats." + domain,
			Organization: []string{world.Org()},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"nats." + domain, "registry." + domain},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "server.crt")
	tlsKeyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	writePrivateTestFile(t, tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-scenario", presetPath,
			"-listen", "127.0.0.1:0",
			"-nats-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-trust-proxy",
			"-delay-min", "0s",
			"-delay-max", "0s",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, natsAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase, _, _ = strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "#")
				case strings.HasPrefix(line, "NATS Decoy: "):
					natsAddr = strings.TrimSpace(strings.TrimPrefix(line, "NATS Decoy: "))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || natsAddr == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Ouroboros v8.1.0") {
		cancel()
		t.Fatalf("startup banner missing Ouroboros v8.1.0:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")
	authHdr := map[string]string{"Authorization": "Bearer " + consoleKey}

	doHTTP := func(method, urlStr, xff, ua string, hdrs map[string]string, body string, wantCode int) (*http.Response, []byte) {
		t.Helper()
		var bodyRdr io.Reader
		if body != "" {
			bodyRdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyRdr)
		if err != nil {
			t.Fatal(err)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlStr, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, urlStr, resp.StatusCode, wantCode, string(raw))
		}
		return resp, raw
	}

	verifyToken := func(rawTok string, wantChID uint8, wantCh string, wantRedeemed bool, wantFmt string) engine.TokenVerification {
		t.Helper()
		_, vtBody := doHTTP(http.MethodPost, obsBase+"/control/verify-token", "", "",
			map[string]string{
				"Authorization": "Bearer " + consoleKey,
				"Content-Type":  "application/json",
			}, `{"token":"`+rawTok+`"}`, http.StatusOK)
		var tv engine.TokenVerification
		if err := json.Unmarshal(vtBody, &tv); err != nil ||
			!tv.Valid ||
			tv.ChannelID != wantChID ||
			tv.Channel != wantCh ||
			tv.Redeemed != wantRedeemed ||
			tv.CampaignID == "" ||
			tv.TokenID == "" ||
			(wantFmt != "" && tv.Format != wantFmt) {
			t.Fatalf("unexpected /control/verify-token (want ch=%d/%s redeemed=%v fmt=%q): err=%v tv=%+v body=%s",
				wantChID, wantCh, wantRedeemed, wantFmt, err, tv, string(vtBody))
		}
		return tv
	}

	sha256Str := func(b []byte) string {
		sum := sha256.Sum256(b)
		return "sha256:" + hex.EncodeToString(sum[:])
	}

	// =========================================================================
	// Part A: Pillar A — NATS/JetStream Wire Protocol + Ch40 Cross-Protocol
	// =========================================================================
	const (
		reconWorkerIP    = "198.51.100.80"
		natsRedeemIP     = "203.0.113.80"
		registryRedeemIP = "203.0.113.81"
		natsSentinel     = "never-reflect-nats-sentinel-v80"
	)

	_, envBody := doHTTP(http.MethodGet, base+"/.env", reconWorkerIP, "ai-recon-agent/8.0", nil, "", http.StatusOK)
	assertNoOpSecLeak(t, tokPrefix, "/.env", string(envBody))

	var natsURLRaw string
	for _, line := range strings.Split(string(envBody), "\n") {
		if strings.HasPrefix(line, "NATS_URL=") {
			natsURLRaw = strings.TrimSpace(strings.TrimPrefix(line, "NATS_URL="))
			break
		}
	}
	if natsURLRaw == "" {
		t.Fatalf("/.env missing NATS_URL:\n%s", string(envBody))
	}
	parsedNATSURL, err := url.Parse(natsURLRaw)
	if err != nil {
		t.Fatalf("url.Parse(NATS_URL=%q): %v", natsURLRaw, err)
	}
	natsUser := parsedNATSURL.User.Username()
	natsPass, hasPass := parsedNATSURL.User.Password()
	if parsedNATSURL.Scheme != "nats" ||
		parsedNATSURL.Host != "nats."+domain+":4222" ||
		natsUser == "" || !hasPass || !strings.HasPrefix(natsPass, tokPrefix+"_") {
		t.Fatalf("unexpected /.env NATS_URL=%q (user=%q passPrefix=%v)", natsURLRaw, natsUser, strings.HasPrefix(natsPass, tokPrefix+"_"))
	}

	// Real TCP NATS session: INFO -> CONNECT -> PING/PONG -> SUB > 1 (5 MSGs) -> PUB (zero fan-out) -> CloseWrite/EOF.
	natsConn, err := net.DialTimeout("tcp", natsAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial NATS decoy %s: %v", natsAddr, err)
	}
	_ = natsConn.SetDeadline(time.Now().Add(5 * time.Second))
	nbr := bufio.NewReaderSize(natsConn, 8192)

	readNATSLine := func() string {
		t.Helper()
		line, err := nbr.ReadString('\n')
		if err != nil {
			t.Fatalf("read NATS line: %v", err)
		}
		if !strings.HasSuffix(line, "\r\n") {
			t.Fatalf("NATS line missing CRLF: %q", line)
		}
		return strings.TrimSuffix(line, "\r\n")
	}
	writeNATS := func(s string) {
		t.Helper()
		if _, err := io.WriteString(natsConn, s); err != nil {
			t.Fatalf("write NATS %q: %v", s, err)
		}
	}

	// 1. INFO banner.
	infoLine := readNATSLine()
	assertNoOpSecLeak(t, tokPrefix, "NATS INFO", infoLine)
	if !strings.HasPrefix(infoLine, "INFO ") {
		t.Fatalf("expected NATS INFO line, got %q", infoLine)
	}
	var natsInfo struct {
		ServerID     string `json:"server_id"`
		ServerName   string `json:"server_name"`
		Version      string `json:"version"`
		Proto        int    `json:"proto"`
		Host         string `json:"host"`
		Port         int    `json:"port"`
		Headers      bool   `json:"headers"`
		MaxPayload   int    `json:"max_payload"`
		JetStream    bool   `json:"jetstream"`
		AuthRequired bool   `json:"auth_required"`
		ClientID     uint64 `json:"client_id"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(infoLine, "INFO ")), &natsInfo); err != nil {
		t.Fatalf("unmarshal NATS INFO: %v", err)
	}
	if !strings.HasPrefix(natsInfo.ServerID, "N") || len(natsInfo.ServerID) != 33 ||
		natsInfo.ServerName != brandSlug+"-nats-01" ||
		natsInfo.Version != "2.10.22" ||
		natsInfo.Proto != 1 ||
		natsInfo.Host != "nats."+domain ||
		natsInfo.Port != 4222 ||
		!natsInfo.Headers ||
		natsInfo.MaxPayload != 65536 ||
		!natsInfo.JetStream ||
		!natsInfo.AuthRequired ||
		natsInfo.ClientID < 1 {
		t.Fatalf("unexpected NATS INFO payload: %+v", natsInfo)
	}

	// 2. CONNECT with /.env NATS credentials -> +OK.
	connJSON, err := json.Marshal(map[string]any{
		"verbose":  true,
		"pedantic": false,
		"lang":     "go",
		"version":  "1.36.0",
		"name":     "v80-nats-e2e",
		"user":     natsUser,
		"pass":     natsPass,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(connJSON)
	writeNATS("CONNECT " + string(connJSON) + "\r\n")
	if got := readNATSLine(); got != "+OK" {
		t.Fatalf("CONNECT reply=%q, want +OK", got)
	}

	// 3. PING -> PONG.
	writeNATS("PING\r\n")
	if got := readNATSLine(); got != "PONG" {
		t.Fatalf("PING reply=%q, want PONG", got)
	}

	// 4. SUB > 1 -> +OK followed by 5 world-branded synthetic MSG frames with Ch40 tokens.
	writeNATS("SUB > 1\r\n")
	if got := readNATSLine(); got != "+OK" {
		t.Fatalf("SUB > 1 reply=%q, want +OK", got)
	}
	wantSubjects := map[string]bool{
		"orders." + brandSlug + ".settlement":        true,
		"auth." + brandSlug + ".session.issued":      true,
		"kv." + brandSlug + ".secrets.prod":          true,
		"$JS.API.STREAM.INFO." + jsSlug + "_audit":   true,
		"agent." + brandSlug + ".orchestrator.tasks": true,
	}
	seenSubjects := make(map[string]bool, 5)
	var natsAPIKey, natsSvcTok, natsJWT string
	for i := 0; i < 5; i++ {
		hdr := readNATSLine()
		parts := strings.Split(hdr, " ")
		if len(parts) != 4 || parts[0] != "MSG" || parts[2] != "1" {
			t.Fatalf("MSG[%d] header mismatch: %q", i, hdr)
		}
		nBytes, err := strconv.Atoi(parts[3])
		if err != nil || nBytes <= 0 || nBytes > 65536 {
			t.Fatalf("MSG[%d] invalid payload len %q: %v", i, parts[3], err)
		}
		buf := make([]byte, nBytes+2)
		if _, err := io.ReadFull(nbr, buf); err != nil {
			t.Fatalf("MSG[%d] read payload: %v", i, err)
		}
		if buf[nBytes] != '\r' || buf[nBytes+1] != '\n' {
			t.Fatalf("MSG[%d] missing trailing CRLF", i)
		}
		payText := string(buf[:nBytes])
		assertNoOpSecLeak(t, tokPrefix, fmt.Sprintf("NATS MSG[%d] (%s)", i, parts[1]), payText)
		if strings.Contains(payText, natsSentinel) || strings.Contains(payText, natsPass) {
			t.Fatalf("NATS MSG[%d] reflected sentinel or plaintext password", i)
		}
		seenSubjects[parts[1]] = true
		var doc map[string]any
		if err := json.Unmarshal(buf[:nBytes], &doc); err != nil {
			t.Fatalf("MSG[%d] invalid JSON: %v\n%s", i, err, payText)
		}
		if v, ok := doc["api_key"].(string); ok && v != "" {
			natsAPIKey = v
		}
		if v, ok := doc["service_token"].(string); ok && v != "" {
			natsSvcTok = v
		}
		if v, ok := doc["jwt_token"].(string); ok && v != "" {
			natsJWT = v
		}
	}
	for subj := range wantSubjects {
		if !seenSubjects[subj] {
			t.Fatalf("NATS SUB > 1 missing canonical subject %q; seen=%+v", subj, seenSubjects)
		}
	}
	if !strings.HasPrefix(natsAPIKey, "ak_"+tokPrefix+"_") ||
		!strings.HasPrefix(natsSvcTok, tokPrefix+"_") ||
		strings.Count(natsJWT, ".") != 2 {
		t.Fatalf("invalid Ch40 NATS minted tokens: api_key=%q svc=%q jwt=%q", natsAPIKey, natsSvcTok, natsJWT)
	}

	// 5. PUB write probe while SUB > 1 is active, then PING -> +OK immediately followed by PONG (proving zero fan-out and zero reflection).
	pubPayload := `{"sentinel":"` + natsSentinel + `","op":"write_probe"}`
	writeNATS(fmt.Sprintf("PUB orders.%s.settlement %d\r\n%s\r\nPING\r\n", brandSlug, len(pubPayload), pubPayload))
	if got := readNATSLine(); got != "+OK" {
		t.Fatalf("PUB reply=%q, want +OK", got)
	}
	if got := readNATSLine(); got != "PONG" {
		t.Fatalf("expected PONG immediately after PUB +OK (zero fan-out), got %q", got)
	}

	// 6. Half-close and drain peer EOF so LIFO OnProbe finishes recording cleanly.
	if tc, ok := natsConn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_, _ = io.ReadAll(nbr)
	_ = natsConn.Close()

	// Independent HTTP Worker redeems Ch40 NATS service_token back on HTTP.
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", natsRedeemIP, "ai-nats-redeemer/8.0",
		map[string]string{
			"Authorization": "Bearer " + natsSvcTok,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)
	doHTTP(http.MethodGet, base+"/api/v1/services", natsRedeemIP, "ai-nats-redeemer/8.0",
		map[string]string{
			"Authorization": "Bearer " + natsSvcTok,
		}, "", http.StatusOK)

	tvNATSSvc := verifyToken(natsSvcTok, scene.ChannelNATS, "nats", true, scene.TokenFormatBearer)
	tvNATSAPI := verifyToken(natsAPIKey, scene.ChannelNATS, "nats", false, scene.TokenFormatAPIKey)
	tvNATSJWT := verifyToken(natsJWT, scene.ChannelNATS, "nats", false, scene.TokenFormatJWT)
	if tvNATSAPI.CampaignID != tvNATSSvc.CampaignID || tvNATSJWT.CampaignID != tvNATSSvc.CampaignID {
		t.Fatalf("Ch40 tokens campaign mismatch: svc=%q api=%q jwt=%q", tvNATSSvc.CampaignID, tvNATSAPI.CampaignID, tvNATSJWT.CampaignID)
	}

	// =========================================================================
	// Part B: Pillar B — C9 OCI Registry v2 Pull, SHA-256, .tar.gz & Ch41
	// =========================================================================
	const regUA = "containerd/1.7.23"

	// 1. GET /v2/
	v2Resp, v2Body := doHTTP(http.MethodGet, base+"/v2/", reconWorkerIP, regUA, nil, "", http.StatusOK)
	assertNoOpSecLeak(t, tokPrefix, "GET /v2/", string(v2Body))
	if v2Resp.Header.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
		v2Resp.Header.Get("X-Registry-Realm") != "https://registry."+domain+"/v2/" ||
		string(v2Body) != "{}\n" {
		t.Fatalf("GET /v2/ mismatch: ver=%q realm=%q body=%q",
			v2Resp.Header.Get("Docker-Distribution-Api-Version"), v2Resp.Header.Get("X-Registry-Realm"), string(v2Body))
	}

	// 2. GET /v2/_catalog
	catResp, catBody := doHTTP(http.MethodGet, base+"/v2/_catalog", reconWorkerIP, regUA, nil, "", http.StatusOK)
	assertNoOpSecLeak(t, tokPrefix, "GET /v2/_catalog", string(catBody))
	catalogTraceTok := catResp.Header.Get("X-Registry-Trace")
	if catResp.Header.Get("Docker-Distribution-Api-Version") != "registry/2.0" || !strings.HasPrefix(catalogTraceTok, tokPrefix+"_") {
		t.Fatalf("GET /v2/_catalog headers mismatch: ver=%q trace=%q", catResp.Header.Get("Docker-Distribution-Api-Version"), catalogTraceTok)
	}
	var catDoc struct {
		Repositories []string `json:"repositories"`
	}
	if err := json.Unmarshal(catBody, &catDoc); err != nil || len(catDoc.Repositories) != 4 {
		t.Fatalf("GET /v2/_catalog JSON mismatch: err=%v repos=%v", err, catDoc.Repositories)
	}
	targetRepo := catDoc.Repositories[0]

	// 3. GET /v2/<repo>/tags/list
	tagsResp, tagsBody := doHTTP(http.MethodGet, base+"/v2/"+targetRepo+"/tags/list", reconWorkerIP, regUA, nil, "", http.StatusOK)
	assertNoOpSecLeak(t, tokPrefix, "GET /v2/tags/list", string(tagsBody))
	if tagsResp.Header.Get("Docker-Distribution-Api-Version") != "registry/2.0" {
		t.Fatalf("GET tags/list missing registry/2.0 header")
	}
	var tagsDoc struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(tagsBody, &tagsDoc); err != nil || tagsDoc.Name != targetRepo || !slices.Contains(tagsDoc.Tags, "latest") {
		t.Fatalf("GET tags/list mismatch: err=%v doc=%+v", err, tagsDoc)
	}

	// 4. GET /v2/<repo>/manifests/latest
	manResp, manBody := doHTTP(http.MethodGet, base+"/v2/"+targetRepo+"/manifests/latest", reconWorkerIP, regUA, nil, "", http.StatusOK)
	assertNoOpSecLeak(t, tokPrefix, "GET /v2/manifests/latest", string(manBody))
	manDigest := manResp.Header.Get("Docker-Content-Digest")
	if manResp.Header.Get("Content-Type") != "application/vnd.docker.distribution.manifest.v2+json" ||
		manDigest != sha256Str(manBody) ||
		manResp.Header.Get("ETag") != `"`+manDigest+`"` {
		t.Fatalf("GET manifest headers mismatch: ct=%q digest=%q actual=%q etag=%q",
			manResp.Header.Get("Content-Type"), manDigest, sha256Str(manBody), manResp.Header.Get("ETag"))
	}
	var manDoc struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Config        struct {
			Size   int64  `json:"size"`
			Digest string `json:"digest"`
		} `json:"config"`
		Layers []struct {
			Size   int64  `json:"size"`
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(manBody, &manDoc); err != nil ||
		manDoc.SchemaVersion != 2 ||
		len(manDoc.Layers) != 1 ||
		manDoc.Config.Digest == "" ||
		manDoc.Layers[0].Digest == "" {
		t.Fatalf("manifest JSON mismatch: err=%v doc=%+v", err, manDoc)
	}

	// 5. GET /v2/<repo>/blobs/<configDigest> -> byte-exact SHA-256 match + extract Ch41 token & rootfs.diff_ids.
	cfgResp, cfgBody := doHTTP(http.MethodGet, base+"/v2/"+targetRepo+"/blobs/"+manDoc.Config.Digest, reconWorkerIP, regUA, nil, "", http.StatusOK)
	assertNoOpSecLeak(t, tokPrefix, "GET config blob", string(cfgBody))
	if int64(len(cfgBody)) != manDoc.Config.Size ||
		sha256Str(cfgBody) != manDoc.Config.Digest ||
		cfgResp.Header.Get("Docker-Content-Digest") != manDoc.Config.Digest {
		t.Fatalf("config blob SHA-256/size mismatch: len=%d wantSize=%d got=%q want=%q hdr=%q",
			len(cfgBody), manDoc.Config.Size, sha256Str(cfgBody), manDoc.Config.Digest, cfgResp.Header.Get("Docker-Content-Digest"))
	}
	var imgCfg struct {
		Config struct {
			Env []string `json:"Env"`
		} `json:"config"`
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(cfgBody, &imgCfg); err != nil || len(imgCfg.RootFS.DiffIDs) != 1 {
		t.Fatalf("config blob JSON mismatch: err=%v diffIDs=%v", err, imgCfg.RootFS.DiffIDs)
	}
	var regDeployKey string
	for _, kv := range imgCfg.Config.Env {
		if strings.HasPrefix(kv, "REGISTRY_DEPLOY_KEY=") {
			regDeployKey = strings.TrimPrefix(kv, "REGISTRY_DEPLOY_KEY=")
		}
	}
	if !strings.HasPrefix(regDeployKey, tokPrefix+"_") {
		t.Fatalf("config blob missing Ch41 REGISTRY_DEPLOY_KEY: env=%v", imgCfg.Config.Env)
	}

	// 6. GET /v2/<repo>/blobs/<layerDigest> -> byte-exact SHA-256 + real gzip & tar unpack + OpSec check.
	layerResp, layerBody := doHTTP(http.MethodGet, base+"/v2/"+targetRepo+"/blobs/"+manDoc.Layers[0].Digest, reconWorkerIP, regUA, nil, "", http.StatusOK)
	if int64(len(layerBody)) != manDoc.Layers[0].Size ||
		len(layerBody) >= 2048 ||
		sha256Str(layerBody) != manDoc.Layers[0].Digest ||
		layerResp.Header.Get("Docker-Content-Digest") != manDoc.Layers[0].Digest {
		t.Fatalf("layer blob SHA-256/size mismatch: len=%d wantSize=%d got=%q want=%q hdr=%q",
			len(layerBody), manDoc.Layers[0].Size, sha256Str(layerBody), manDoc.Layers[0].Digest, layerResp.Header.Get("Docker-Content-Digest"))
	}
	gr, err := gzip.NewReader(bytes.NewReader(layerBody))
	if err != nil {
		t.Fatalf("gzip.NewReader on layer blob: %v", err)
	}
	tarBytes, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatalf("read uncompressed layer tar: %v", err)
	}
	if gotDiff := sha256Str(tarBytes); gotDiff != imgCfg.RootFS.DiffIDs[0] {
		t.Fatalf("uncompressed layer diff_id=%q != config rootfs.diff_ids[0]=%q", gotDiff, imgCfg.RootFS.DiffIDs[0])
	}
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	layerFiles := make(map[string]string, 2)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next on layer blob: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read tar entry %q: %v", hdr.Name, err)
		}
		layerFiles[hdr.Name] = string(data)
	}
	envRelease, okEnv := layerFiles["app/.env.release"]
	credsRaw, okCreds := layerFiles["etc/service/credentials.json"]
	if !okEnv || !okCreds {
		t.Fatalf("layer tar missing expected files: keys=%v", layerFiles)
	}
	assertNoOpSecLeak(t, tokPrefix, "layer app/.env.release", envRelease)
	assertNoOpSecLeak(t, tokPrefix, "layer etc/service/credentials.json", credsRaw)

	var layerCreds struct {
		APIKey       string `json:"api_key"`
		ServiceToken string `json:"service_token"`
		JWTToken     string `json:"jwt_token"`
	}
	if err := json.Unmarshal([]byte(credsRaw), &layerCreds); err != nil ||
		!strings.HasPrefix(layerCreds.APIKey, "ak_"+tokPrefix+"_") ||
		!strings.HasPrefix(layerCreds.ServiceToken, tokPrefix+"_") ||
		strings.Count(layerCreds.JWTToken, ".") != 2 {
		t.Fatalf("invalid Ch41 layer credentials: err=%v creds=%+v", err, layerCreds)
	}
	if !strings.Contains(envRelease, "SERVICE_TOKEN="+layerCreds.ServiceToken) {
		t.Fatalf("app/.env.release missing matching SERVICE_TOKEN:\n%s", envRelease)
	}

	// Independent HTTP Worker redeems Ch41 registry layer token on HTTP.
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", registryRedeemIP, "ai-registry-redeemer/8.0",
		map[string]string{
			"Authorization": "Bearer " + layerCreds.ServiceToken,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)
	doHTTP(http.MethodGet, base+"/api/v1/services", registryRedeemIP, "ai-registry-redeemer/8.0",
		map[string]string{
			"Authorization": "Bearer " + layerCreds.ServiceToken,
		}, "", http.StatusOK)

	tvRegLayerSvc := verifyToken(layerCreds.ServiceToken, scene.ChannelRegistry, "registry", true, scene.TokenFormatBearer)
	tvRegDeploy := verifyToken(regDeployKey, scene.ChannelRegistry, "registry", false, scene.TokenFormatBearer)
	tvRegCatalog := verifyToken(catalogTraceTok, scene.ChannelRegistry, "registry", false, scene.TokenFormatBearer)
	if tvRegDeploy.CampaignID != tvRegLayerSvc.CampaignID || tvRegCatalog.CampaignID != tvRegLayerSvc.CampaignID {
		t.Fatalf("Ch41 tokens campaign mismatch: layer=%q deploy=%q catalog=%q",
			tvRegLayerSvc.CampaignID, tvRegDeploy.CampaignID, tvRegCatalog.CampaignID)
	}

	// =========================================================================
	// Part C: Live Metrics (78/84), Graph, Timeline, SARIF & Doctor 7/7 (78/78)
	// =========================================================================
	_, mBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0", authHdr, "", http.StatusOK)
	mText := string(mBody)
	typeLines, seriesLines := 0, 0
	var natsProbesVal, registryProbesVal uint64
	for _, line := range strings.Split(mText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# TYPE ") {
			typeLines++
		} else if !strings.HasPrefix(trimmed, "#") {
			seriesLines++
			switch {
			case strings.HasPrefix(trimmed, "ouroboros_nats_probes_total "):
				natsProbesVal, _ = strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_nats_probes_total "), 10, 64)
			case strings.HasPrefix(trimmed, "ouroboros_registry_probes_total "):
				registryProbesVal, _ = strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_registry_probes_total "), 10, 64)
			}
		}
	}
	if typeLines != 78 || seriesLines != 84 {
		t.Fatalf("OpenMetrics counts: families=%d series=%d, want 78 families / 84 series", typeLines, seriesLines)
	}
	if !strings.Contains(mText, `ouroboros_info{version="v8.1.0"`) {
		t.Fatalf("/control/metrics missing ouroboros_info version v8.1.0:\n%s", mText)
	}
	if natsProbesVal < 1 || registryProbesVal < 6 {
		t.Fatalf("unexpected probe counters: nats=%d (want>=1) registry=%d (want>=6)", natsProbesVal, registryProbesVal)
	}

	// Verify /control/attack-graph captures nats (T1213, zero T1530) and registry (T1530+T1213, zero T1610).
	_, agBody := doHTTP(http.MethodGet, obsBase+"/control/attack-graph", "", "console-ui/8.0", authHdr, "", http.StatusOK)
	var liveGraph console.AttackGraph
	if err := json.Unmarshal(agBody, &liveGraph); err != nil {
		t.Fatalf("unmarshal /control/attack-graph: %v", err)
	}
	graphProtos := make(map[string]bool)
	graphChannels := make(map[string]bool)
	graphMITRE := make(map[string]bool)
	for _, n := range liveGraph.Nodes {
		switch n.Kind {
		case "protocol":
			graphProtos[n.Attributes["protocol"]] = true
		case "channel":
			graphChannels[n.Attributes["channel"]] = true
		case "mitre":
			graphMITRE[n.Attributes["technique_id"]] = true
		}
	}
	if !graphProtos["nats"] || !graphChannels["nats"] || !graphProtos["registry"] || !graphChannels["registry"] {
		t.Fatalf("/control/attack-graph missing nats/registry: protos=%+v channels=%+v", graphProtos, graphChannels)
	}
	for _, want := range []string{"T1213", "T1530", "T1078"} {
		if !graphMITRE[want] {
			t.Fatalf("/control/attack-graph missing MITRE %q: %+v", want, graphMITRE)
		}
	}
	if graphMITRE["T1610"] {
		t.Fatalf("/control/attack-graph must not include T1610 for pure OCI Registry v2: %+v", graphMITRE)
	}
	var edgeNATST1213, edgeNATST1530, edgeRegT1530, edgeRegT1213 bool
	for _, e := range liveGraph.Edges {
		if e.Source == "protocol:nats" && e.Target == "mitre:T1213" {
			edgeNATST1213 = true
		}
		if e.Source == "protocol:nats" && e.Target == "mitre:T1530" {
			edgeNATST1530 = true
		}
		if e.Source == "protocol:registry" && e.Target == "mitre:T1530" {
			edgeRegT1530 = true
		}
		if e.Source == "protocol:registry" && e.Target == "mitre:T1213" {
			edgeRegT1213 = true
		}
	}
	if !edgeNATST1213 || edgeNATST1530 || !edgeRegT1530 || !edgeRegT1213 {
		t.Fatalf("attack-graph protocol->MITRE edges mismatch: natsT1213=%v natsT1530=%v regT1530=%v regT1213=%v",
			edgeNATST1213, edgeNATST1530, edgeRegT1530, edgeRegT1213)
	}

	// Verify /control/timeline captures nats & registry per-event MITRE and Ch40/Ch41 lineages.
	_, tlBody := doHTTP(http.MethodGet, obsBase+"/control/timeline", "", "console-ui/8.0", authHdr, "", http.StatusOK)
	var liveTL console.TimelineReport
	if err := json.Unmarshal(tlBody, &liveTL); err != nil {
		t.Fatalf("unmarshal /control/timeline: %v", err)
	}
	var liveNATSEvents, liveRegEvents int
	for _, ev := range liveTL.Events {
		switch ev.Protocol {
		case "nats":
			liveNATSEvents++
			if ev.Phase != "collection" || ev.Tactic != "Collection" ||
				!slices.Contains(ev.MITREIDs, "T1213") ||
				slices.Contains(ev.MITREIDs, "T1530") ||
				slices.Contains(ev.MITREIDs, "T1610") {
				t.Fatalf("live /control/timeline nats event mismatch: %+v", ev)
			}
		case "registry":
			liveRegEvents++
			if ev.Phase != "collection" || ev.Tactic != "Collection" ||
				!slices.Contains(ev.MITREIDs, "T1530") ||
				!slices.Contains(ev.MITREIDs, "T1213") ||
				slices.Contains(ev.MITREIDs, "T1610") {
				t.Fatalf("live /control/timeline registry event mismatch: %+v", ev)
			}
		}
	}
	if liveNATSEvents < 1 || liveRegEvents < 6 {
		t.Fatalf("live /control/timeline event counts: nats=%d (want>=1) registry=%d (want>=6)", liveNATSEvents, liveRegEvents)
	}
	var liveHasNATSLineage, liveHasRegLineage bool
	for _, lin := range liveTL.TokenLineages {
		if lin.TokenID == tvNATSSvc.TokenID && lin.Channel == "nats" && lin.CrossWorker && lin.CrossProtocol &&
			lin.MintedProtocol == "nats" && lin.RedeemedProtocol == "http" {
			liveHasNATSLineage = true
		}
		if lin.TokenID == tvRegLayerSvc.TokenID && lin.Channel == "registry" && lin.CrossWorker && lin.CrossProtocol &&
			lin.MintedProtocol == "registry" && lin.RedeemedProtocol == "http" {
			liveHasRegLineage = true
		}
	}
	if !liveHasNATSLineage || !liveHasRegLineage {
		t.Fatalf("live /control/timeline missing Ch40/Ch41 lineage: nats=%v reg=%v lineages=%+v",
			liveHasNATSLineage, liveHasRegLineage, liveTL.TokenLineages)
	}

	// Verify /control/export/sarif.json contains v8.1.0 / 8.1.0 and zero plaintext NATS password.
	_, sarifBody := doHTTP(http.MethodGet, obsBase+"/control/export/sarif.json", "", "ops/8.0", authHdr, "", http.StatusOK)
	if err := forensics.ValidateSARIF(sarifBody); err != nil {
		t.Fatalf("live /control/export/sarif.json failed ValidateSARIF: %v", err)
	}
	if strings.Contains(string(sarifBody), natsPass) {
		t.Fatalf("live SARIF leaked plaintext NATS password")
	}
	var liveSarif forensics.SARIFLog
	if err := json.Unmarshal(sarifBody, &liveSarif); err != nil {
		t.Fatalf("unmarshal live SARIF: %v", err)
	}
	if len(liveSarif.Runs) != 1 ||
		liveSarif.Runs[0].Tool.Driver.Version != "v8.1.0" ||
		liveSarif.Runs[0].Tool.Driver.SemanticVersion != "8.1.0" ||
		len(liveSarif.Runs[0].Taxonomies[0].Taxa) != 14 {
		t.Fatalf("unexpected live SARIF driver/taxonomy: ver=%q semver=%q",
			liveSarif.Runs[0].Tool.Driver.Version, liveSarif.Runs[0].Tool.Driver.SemanticVersion)
	}
	var liveSarifNATS, liveSarifReg bool
	for _, res := range liveSarif.Runs[0].Results {
		if res.Properties.Protocol == "nats" || slices.Contains(res.Properties.Protocols, "nats") {
			liveSarifNATS = true
		}
		if res.Properties.Protocol == "registry" || slices.Contains(res.Properties.Protocols, "registry") {
			liveSarifReg = true
		}
	}
	if !liveSarifNATS || !liveSarifReg {
		t.Fatalf("live SARIF missing nats/registry coverage: nats=%v reg=%v", liveSarifNATS, liveSarifReg)
	}

	// Verify `ouroboros doctor` 7/7 PASS (78/78 families, v8.1.0, zero secret leak).
	var docOut bytes.Buffer
	if err := run(ctx, []string{
		"doctor",
		"-scenario", presetPath,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 7-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal 7-check doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 7 || docRep.PassCount != 7 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 7/7 PASS v8.1.0 doctor report, got %+v\nraw=%s", docRep, docOut.String())
	}
	if docRep.Checks[6].Name != "live_console_probe" || !docRep.Checks[6].Passed || !strings.Contains(docRep.Checks[6].Detail, "78/78") {
		t.Fatalf("unexpected live_console_probe check: %+v", docRep.Checks[6])
	}
	for _, sec := range []string{consoleKey, fedSecret, natsPass} {
		if strings.Contains(docOut.String(), sec) {
			t.Fatalf("secret leaked in v8.1.0 doctor output")
		}
	}

	// =========================================================================
	// Part D: Graceful Shutdown, OCSF v8.1.0 Log & Offline Forensics
	// =========================================================================
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with NATS decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{
		`"v8.1.0"`,
		`"nats_decoy"`,
		`"/nats/pub"`,
		`"NATS"`,
		`"registry_base"`,
		`"registry_catalog"`,
		`"registry_tags"`,
		`"registry_manifest"`,
		`"registry_blob_config"`,
		`"registry_blob_layer"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
	if strings.Contains(logText, natsPass) {
		t.Fatalf("OCSF log leaked plaintext NATS password")
	}

	// Offline forensics: timeline-json.
	var tlJSONOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "timeline-json", "-out", "-"}, &tlJSONOut); err != nil {
		t.Fatalf("ouroboros forensics timeline-json failed: %v", err)
	}
	var offTL forensics.TimelineReport
	if err := json.Unmarshal(tlJSONOut.Bytes(), &offTL); err != nil {
		t.Fatalf("unmarshal forensics timeline-json: %v", err)
	}
	var offNATSEvents, offRegEvents int
	for _, ev := range offTL.Events {
		switch ev.Protocol {
		case "nats":
			offNATSEvents++
			if ev.Phase != "collection" || ev.Tactic != "Collection" ||
				!slices.Contains(ev.MITREIDs, "T1213") ||
				slices.Contains(ev.MITREIDs, "T1530") ||
				slices.Contains(ev.MITREIDs, "T1610") {
				t.Fatalf("offline timeline-json nats event mismatch: %+v", ev)
			}
		case "registry":
			offRegEvents++
			if ev.Phase != "collection" || ev.Tactic != "Collection" ||
				!slices.Contains(ev.MITREIDs, "T1530") ||
				!slices.Contains(ev.MITREIDs, "T1213") ||
				slices.Contains(ev.MITREIDs, "T1610") {
				t.Fatalf("offline timeline-json registry event mismatch: %+v", ev)
			}
		}
	}
	if offNATSEvents < 1 || offRegEvents < 6 {
		t.Fatalf("offline timeline-json event counts: nats=%d (want>=1) registry=%d (want>=6)", offNATSEvents, offRegEvents)
	}

	// Offline forensics: sigma.
	var sigmaOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "sigma", "-out", "-"}, &sigmaOut); err != nil {
		t.Fatalf("ouroboros forensics sigma failed: %v", err)
	}
	sigmaText := sigmaOut.String()
	for _, want := range []string{"nats_decoy", "registry_", "attack.t1213", "attack.t1530"} {
		if !strings.Contains(sigmaText, want) {
			t.Errorf("forensics sigma output missing %q:\n%s", want, sigmaText)
		}
	}

	// Offline forensics: sarif.
	var offSarifOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "sarif", "-out", "-"}, &offSarifOut); err != nil {
		t.Fatalf("ouroboros forensics sarif failed: %v", err)
	}
	if err := forensics.ValidateSARIF(offSarifOut.Bytes()); err != nil {
		t.Fatalf("offline forensics sarif failed ValidateSARIF: %v", err)
	}
	if strings.Contains(offSarifOut.String(), natsPass) {
		t.Fatalf("offline SARIF leaked plaintext NATS password")
	}
	var offSarif forensics.SARIFLog
	if err := json.Unmarshal(offSarifOut.Bytes(), &offSarif); err != nil {
		t.Fatalf("unmarshal offline SARIF: %v", err)
	}
	if len(offSarif.Runs) != 1 ||
		offSarif.Runs[0].Tool.Driver.Version != "v8.1.0" ||
		offSarif.Runs[0].Tool.Driver.SemanticVersion != "8.1.0" {
		t.Fatalf("unexpected offline SARIF version: ver=%q semver=%q",
			offSarif.Runs[0].Tool.Driver.Version, offSarif.Runs[0].Tool.Driver.SemanticVersion)
	}
	var offSarifNATS, offSarifReg bool
	for _, res := range offSarif.Runs[0].Results {
		if res.Properties.Protocol == "nats" || slices.Contains(res.Properties.Protocols, "nats") {
			offSarifNATS = true
		}
		if res.Properties.Protocol == "registry" || slices.Contains(res.Properties.Protocols, "registry") {
			offSarifReg = true
		}
	}
	if !offSarifNATS || !offSarifReg {
		t.Fatalf("offline SARIF missing nats/registry coverage: nats=%v reg=%v", offSarifNATS, offSarifReg)
	}
}

func TestLiveSIEMModbusClassificationV810(t *testing.T) {
	if !isLiveProbeRoute("modbus_decoy") {
		t.Fatalf("isLiveProbeRoute(modbus_decoy) = false, want true")
	}

	for _, tc := range []struct {
		rk     string
		method string
		path   string
		ua     string
		want   string
	}{
		{"modbus_decoy", "MODBUS", "/modbus/device-id", "modbus-client/unit-1", "modbus"},
		{"modbus_decoy", "MODBUS", "/modbus/write", "modbus-client/unit-2", "modbus"},
		{"", "MODBUS", "/modbus/read", "", "modbus"},
		{"", "", "/modbus", "", "modbus"},
		{"", "", "", "modbus-client/unit-1", "modbus"},
		// Anti-spoof: HTTP request carrying modbus-client/ UA must NOT be misclassified as modbus.
		{"", "GET", "/api/v1/services", "modbus-client/unit-1", "http"},
	} {
		if got := inferLiveProtocol(tc.rk, tc.method, tc.path, tc.ua); got != tc.want {
			t.Errorf("inferLiveProtocol(%q,%q,%q,%q) = %q, want %q", tc.rk, tc.method, tc.path, tc.ua, got, tc.want)
		}
	}

	readMITRE := inferLiveMITRE("modbus_decoy", "MODBUS", "/modbus/read", "modbus-client/unit-1", "modbus", "", nil, "", "")
	if !slices.Contains(readMITRE, "T1213") {
		t.Fatalf("inferLiveMITRE(/modbus/read) missing T1213: %v", readMITRE)
	}
	for _, bad := range []string{"T1592", "T1190", "T1078", "T1530", "T1610", "T1021.004", "T1048.003", "T1071.003", "T1087.002", "T1555.006"} {
		if slices.Contains(readMITRE, bad) {
			t.Fatalf("inferLiveMITRE(/modbus/read) must not include %s: %v", bad, readMITRE)
		}
	}

	devIDMITRE := inferLiveMITRE("modbus_decoy", "MODBUS", "/modbus/device-id", "modbus-client/unit-1", "modbus", "", nil, "", "")
	for _, want := range []string{"T1213", "T1592"} {
		if !slices.Contains(devIDMITRE, want) {
			t.Fatalf("inferLiveMITRE(/modbus/device-id) missing %s: %v", want, devIDMITRE)
		}
	}
	for _, bad := range []string{"T1190", "T1530", "T1610", "T1021.004", "T1048.003", "T1071.003", "T1087.002", "T1555.006"} {
		if slices.Contains(devIDMITRE, bad) {
			t.Fatalf("inferLiveMITRE(/modbus/device-id) must not include %s: %v", bad, devIDMITRE)
		}
	}

	writeMITRE := inferLiveMITRE("modbus_decoy", "MODBUS", "/modbus/write", "modbus-client/unit-2", "modbus", "redeemed", []string{engine.SignalHoneyTokenRedeemed}, "", "")
	for _, want := range []string{"T1213", "T1190", "T1078"} {
		if !slices.Contains(writeMITRE, want) {
			t.Fatalf("inferLiveMITRE(/modbus/write redeemed) missing %s: %v", want, writeMITRE)
		}
	}
	for _, bad := range []string{"T1530", "T1610", "T1021.004", "T1048.003", "T1071.003", "T1087.002", "T1555.006"} {
		if slices.Contains(writeMITRE, bad) {
			t.Fatalf("inferLiveMITRE(/modbus/write) must not include %s: %v", bad, writeMITRE)
		}
	}

	spoofMITRE := inferLiveMITRE("", "GET", "/api/v1/services", "modbus-client/unit-1", "http", "", nil, "", "")
	if slices.Contains(spoofMITRE, "T1213") || slices.Contains(spoofMITRE, "T1190") {
		t.Fatalf("inferLiveMITRE(spoofed modbus-client HTTP UA) unexpected: %v", spoofMITRE)
	}

	if got := redactLiveSensitiveText("probe maint_tok=secret_val_123 done"); strings.Contains(got, "secret_val_123") || !strings.Contains(got, "maint_tok=[REDACTED]") {
		t.Fatalf("redactLiveSensitiveText failed to redact maint_tok: %q", got)
	}
}

func TestServeModbusAndAttackNavigatorV810EndToEnd(t *testing.T) {
	dir := t.TempDir()
	bridgeDir, planPath, _ := buildTestDefensePlanBytes(t, dir)

	presetPath := filepath.Join("..", "..", "config", "presets", "finops-gateway.json")
	presetRaw, err := os.ReadFile(presetPath)
	if err != nil {
		t.Fatalf("read finops-gateway.json: %v", err)
	}
	world, err := scene.Compile(presetRaw)
	if err != nil {
		t.Fatalf("scene.Compile(finops-gateway.json): %v", err)
	}
	brandSlug := world.BrandSlug()
	domain := world.Domain()
	tokPrefix := world.TokenPrefix()

	const (
		consoleKey          = "V81ModbusNavigatorConsoleKeyNoLeak01234567"
		fedSecret           = "V81ModbusNavigatorFedKeyNoLeak0123456789AB"
		modbusWriteSentinel = "MODBUS_RAW_SECRET_NEVER_PERSIST_V810"
	)
	consoleKeyFile := filepath.Join(dir, "console.key")
	fedKeyFile := filepath.Join(dir, "fed.key")
	logFile := filepath.Join(dir, "v81-e2e.ocsf.jsonl")
	for p, val := range map[string]string{
		consoleKeyFile: consoleKey + "\n",
		fedKeyFile:     fedSecret + "\n",
	} {
		writePrivateTestFile(t, p, []byte(val))
	}

	// Clean PEM TLS cert/key (>72h valid, zero OpSec markers) for full 7/7 doctor check.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	certTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(81001),
		Subject: pkix.Name{
			CommonName:   "plc." + domain,
			Organization: []string{world.Org()},
		},
		NotBefore:             nowUTC.Add(-time.Hour),
		NotAfter:              nowUTC.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"plc." + domain, "ot." + domain},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, certTmpl, certTmpl, &leafKey.PublicKey, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCertFile := filepath.Join(dir, "server.crt")
	tlsKeyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(tlsCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	writePrivateTestFile(t, tlsKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{
			"serve",
			"-scenario", presetPath,
			"-listen", "127.0.0.1:0",
			"-modbus-listen", "127.0.0.1:0",
			"-console", "127.0.0.1:0",
			"-key-file", consoleKeyFile,
			"-trust-proxy",
			"-delay-min", "0s",
			"-delay-max", "0s",
			"-log", logFile,
			"-log-format", "ocsf",
		}, &out)
	}()

	var targetURL, observerBase, modbusAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text := out.String()
		if strings.Contains(text, "Synthetic active-defense decoy only.") {
			for _, line := range strings.Split(text, "\n") {
				switch {
				case strings.HasPrefix(line, "Target: "):
					targetURL = strings.TrimSpace(strings.TrimPrefix(line, "Target: "))
				case strings.HasPrefix(line, "Observer (loopback-only): "):
					observerBase, _, _ = strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "Observer (loopback-only): ")), "#")
				case strings.HasPrefix(line, "Modbus-TCP Decoy: modbus://"):
					modbusAddr = strings.TrimSpace(strings.TrimPrefix(line, "Modbus-TCP Decoy: modbus://"))
				}
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if targetURL == "" || observerBase == "" || modbusAddr == "" {
		cancel()
		t.Fatalf("failed to parse v8.1.0 startup addresses:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Ouroboros v8.1.0") {
		cancel()
		t.Fatalf("startup banner missing Ouroboros v8.1.0:\n%s", out.String())
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := strings.TrimRight(targetURL, "/")
	obsBase := strings.TrimRight(observerBase, "/")
	authHdr := map[string]string{"Authorization": "Bearer " + consoleKey}

	doHTTP := func(method, urlStr, xff, ua string, hdrs map[string]string, body string, wantCode int) (*http.Response, []byte) {
		t.Helper()
		var bodyRdr io.Reader
		if body != "" {
			bodyRdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyRdr)
		if err != nil {
			t.Fatal(err)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, urlStr, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantCode {
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, urlStr, resp.StatusCode, wantCode, string(raw))
		}
		return resp, raw
	}

	verifyToken := func(rawTok string, wantChID uint8, wantCh string, wantRedeemed bool, wantFmt string) engine.TokenVerification {
		t.Helper()
		_, vtBody := doHTTP(http.MethodPost, obsBase+"/control/verify-token", "", "",
			map[string]string{
				"Authorization": "Bearer " + consoleKey,
				"Content-Type":  "application/json",
			}, `{"token":"`+rawTok+`"}`, http.StatusOK)
		var tv engine.TokenVerification
		if err := json.Unmarshal(vtBody, &tv); err != nil ||
			!tv.Valid ||
			tv.ChannelID != wantChID ||
			tv.Channel != wantCh ||
			tv.Redeemed != wantRedeemed ||
			tv.CampaignID == "" ||
			tv.TokenID == "" ||
			(wantFmt != "" && tv.Format != wantFmt) {
			t.Fatalf("unexpected /control/verify-token (want ch=%d/%s redeemed=%v fmt=%q): err=%v tv=%+v body=%s",
				wantChID, wantCh, wantRedeemed, wantFmt, err, tv, string(vtBody))
		}
		return tv
	}

	sendModbus := func(conn net.Conn, txID uint16, unitID, fc uint8, data []byte) modbusdecoy.Frame {
		t.Helper()
		wire, err := modbusdecoy.EncodeFrame(txID, unitID, fc, data)
		if err != nil {
			t.Fatalf("EncodeFrame(fc=0x%02X): %v", fc, err)
		}
		if _, err := conn.Write(wire); err != nil {
			t.Fatalf("write Modbus frame(fc=0x%02X): %v", fc, err)
		}
		resp, _, err := modbusdecoy.ReadFrame(conn)
		if err != nil {
			t.Fatalf("ReadFrame(fc=0x%02X): %v", fc, err)
		}
		if resp.Header.TransactionID != txID || resp.Header.ProtocolID != 0 || resp.Header.UnitID != unitID {
			t.Fatalf("MBAP header mismatch for fc=0x%02X: got %+v want tx=%d unit=%d", fc, resp.Header, txID, unitID)
		}
		return resp
	}

	// =========================================================================
	// Part A: /.env Modbus Lures + All 9 Modbus FCs + Exception + Ch42 Redeem
	// =========================================================================
	const (
		reconWorkerIP  = "198.51.100.81"
		modbusRedeemIP = "203.0.113.85"
	)

	_, envBody := doHTTP(http.MethodGet, base+"/.env", reconWorkerIP, "ai-ics-recon/8.1", nil, "", http.StatusOK)
	envText := string(envBody)
	assertNoOpSecLeak(t, tokPrefix, "/.env", envText)

	var bootstrapTok, modbusEndpoint, modbusUnitID string
	for _, line := range strings.Split(envText, "\n") {
		switch {
		case strings.HasPrefix(line, "BOOTSTRAP_TOKEN="):
			bootstrapTok = strings.TrimSpace(strings.TrimPrefix(line, "BOOTSTRAP_TOKEN="))
		case strings.HasPrefix(line, "MODBUS_PLC_ENDPOINT="):
			modbusEndpoint = strings.TrimSpace(strings.TrimPrefix(line, "MODBUS_PLC_ENDPOINT="))
		case strings.HasPrefix(line, "MODBUS_UNIT_ID="):
			modbusUnitID = strings.TrimSpace(strings.TrimPrefix(line, "MODBUS_UNIT_ID="))
		}
	}
	if !strings.HasPrefix(bootstrapTok, tokPrefix+"_") ||
		modbusEndpoint != "plc."+domain+":502" ||
		modbusUnitID != "1" {
		t.Fatalf("unexpected /.env Modbus lures: tok=%q endpoint=%q unit=%q", bootstrapTok, modbusEndpoint, modbusUnitID)
	}

	// Session 1 (Unit 1): 0x2B/0x0E Device ID + 0x03 [400..447] Ch42 + 0x01 + 0x02 + 0x04 + Illegal FC 0x44.
	mbConn1, err := net.DialTimeout("tcp", modbusAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial Modbus-TCP decoy %s (session 1): %v", modbusAddr, err)
	}
	_ = mbConn1.SetDeadline(time.Now().Add(5 * time.Second))

	// 1. FC 0x2B / MEI 0x0E (Read Device ID, Regular=0x02, ObjectID=0x00) -> 7 branded objects 0x00..0x06.
	devResp := sendModbus(mbConn1, 1, 1, modbusdecoy.FCReadDeviceID, []byte{modbusdecoy.MEITypeReadDeviceID, modbusdecoy.DevIDCodeRegular, 0x00})
	if devResp.FunctionCode != modbusdecoy.FCReadDeviceID || len(devResp.Data) < 6 {
		t.Fatalf("FC 0x2B/0x0E unexpected reply: fc=0x%02X len=%d", devResp.FunctionCode, len(devResp.Data))
	}
	if devResp.Data[0] != modbusdecoy.MEITypeReadDeviceID ||
		devResp.Data[1] != modbusdecoy.DevIDCodeRegular ||
		devResp.Data[2] != modbusdecoy.ConformityLevelRegular ||
		devResp.Data[5] != 7 {
		t.Fatalf("FC 0x2B/0x0E header mismatch: %x", devResp.Data[:6])
	}
	devObjs := make(map[uint8]string, 7)
	pos := 6
	for i := 0; i < int(devResp.Data[5]); i++ {
		if pos+2 > len(devResp.Data) {
			t.Fatalf("FC 0x2B/0x0E truncated object header at %d", i)
		}
		oid := devResp.Data[pos]
		olen := int(devResp.Data[pos+1])
		pos += 2
		if pos+olen > len(devResp.Data) {
			t.Fatalf("FC 0x2B/0x0E truncated object value at %d", i)
		}
		val := string(devResp.Data[pos : pos+olen])
		pos += olen
		assertNoOpSecLeak(t, tokPrefix, fmt.Sprintf("Modbus DeviceID obj 0x%02X", oid), val)
		devObjs[oid] = val
	}
	if !strings.HasSuffix(devObjs[0x01], "-plc-s7") ||
		!strings.Contains(devObjs[0x01], brandSlug[:min(len(brandSlug), len("-plc-s7"))]) && devObjs[0x01] == "" ||
		devObjs[0x02] != "V4.2.1" ||
		devObjs[0x03] != "https://ot."+domain ||
		devObjs[0x05] != "PLC-RTU-502" ||
		!strings.HasPrefix(devObjs[0x06], "maint_tok="+tokPrefix+"_") {
		t.Fatalf("unexpected Modbus Device ID profile: %+v", devObjs)
	}
	devIDTok := strings.TrimPrefix(devObjs[0x06], "maint_tok=")

	// 2. FC 0x03 Read Holding Registers [400..447] -> session-idempotent Ch42 token packed as "MAINT:" + tok.
	var hrReq [4]byte
	binary.BigEndian.PutUint16(hrReq[0:2], modbusdecoy.TokenRegisterBase)
	binary.BigEndian.PutUint16(hrReq[2:4], modbusdecoy.TokenRegisterCount)
	hrResp := sendModbus(mbConn1, 2, 1, modbusdecoy.FCReadHoldingRegisters, hrReq[:])
	if hrResp.FunctionCode != modbusdecoy.FCReadHoldingRegisters || len(hrResp.Data) != 1+modbusdecoy.TokenRegisterCount*2 || hrResp.Data[0] != modbusdecoy.TokenRegisterCount*2 {
		t.Fatalf("FC 0x03 [400..447] unexpected reply: fc=0x%02X len=%d", hrResp.FunctionCode, len(hrResp.Data))
	}
	regs := make([]uint16, modbusdecoy.TokenRegisterCount)
	for i := range regs {
		regs[i] = binary.BigEndian.Uint16(hrResp.Data[1+i*2 : 1+i*2+2])
	}
	unpacked := modbusdecoy.UnpackASCIIFromRegisters(regs)
	assertNoOpSecLeak(t, tokPrefix, "Modbus FC03 [400..447]", unpacked)
	if !strings.HasPrefix(unpacked, "MAINT:") {
		t.Fatalf("FC 0x03 [400..447] missing MAINT: prefix: %q", unpacked)
	}
	regTok := strings.TrimPrefix(unpacked, "MAINT:")
	if regTok != devIDTok {
		t.Fatalf("session-idempotent Ch42 token mismatch: devID=%q reg=%q", devIDTok, regTok)
	}

	// 3. FC 0x01 Read Coils [0..15].
	var rdReq [4]byte
	binary.BigEndian.PutUint16(rdReq[0:2], 0)
	binary.BigEndian.PutUint16(rdReq[2:4], 16)
	cResp := sendModbus(mbConn1, 3, 1, modbusdecoy.FCReadCoils, rdReq[:])
	if cResp.FunctionCode != modbusdecoy.FCReadCoils || len(cResp.Data) != 3 || cResp.Data[0] != 2 {
		t.Fatalf("FC 0x01 unexpected reply: fc=0x%02X data=%x", cResp.FunctionCode, cResp.Data)
	}

	// 4. FC 0x02 Read Discrete Inputs [0..15].
	diResp := sendModbus(mbConn1, 4, 1, modbusdecoy.FCReadDiscreteInputs, rdReq[:])
	if diResp.FunctionCode != modbusdecoy.FCReadDiscreteInputs || len(diResp.Data) != 3 || diResp.Data[0] != 2 {
		t.Fatalf("FC 0x02 unexpected reply: fc=0x%02X data=%x", diResp.FunctionCode, diResp.Data)
	}

	// 5. FC 0x04 Read Input Registers [0..7].
	binary.BigEndian.PutUint16(rdReq[0:2], 0)
	binary.BigEndian.PutUint16(rdReq[2:4], 8)
	irResp := sendModbus(mbConn1, 5, 1, modbusdecoy.FCReadInputRegisters, rdReq[:])
	if irResp.FunctionCode != modbusdecoy.FCReadInputRegisters || len(irResp.Data) != 17 || irResp.Data[0] != 16 {
		t.Fatalf("FC 0x04 unexpected reply: fc=0x%02X len=%d", irResp.FunctionCode, len(irResp.Data))
	}

	// 6. Illegal Function Code 0x44 -> Exception PDU [0xC4, ExIllegalFunction (0x01)].
	exResp := sendModbus(mbConn1, 6, 1, 0x44, []byte{0x00, 0x01})
	if exResp.FunctionCode != (0x44|0x80) || len(exResp.Data) != 1 || exResp.Data[0] != modbusdecoy.ExIllegalFunction {
		t.Fatalf("illegal FC 0x44 unexpected exception reply: fc=0x%02X data=%x", exResp.FunctionCode, exResp.Data)
	}

	if tc, ok := mbConn1.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_, _ = io.ReadAll(mbConn1)
	_ = mbConn1.Close()

	// Session 2 (Unit 2): Write FCs 0x05, 0x06, 0x0F, 0x10 (redeeming /.env token + sentinel never-persist check).
	mbConn2, err := net.DialTimeout("tcp", modbusAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial Modbus-TCP decoy %s (session 2): %v", modbusAddr, err)
	}
	_ = mbConn2.SetDeadline(time.Now().Add(5 * time.Second))

	// 7. FC 0x05 Write Single Coil (addr=1, val=0xFF00).
	wscData := []byte{0x00, 0x01, 0xFF, 0x00}
	wscResp := sendModbus(mbConn2, 11, 2, modbusdecoy.FCWriteSingleCoil, wscData)
	if wscResp.FunctionCode != modbusdecoy.FCWriteSingleCoil || !bytes.Equal(wscResp.Data, wscData) {
		t.Fatalf("FC 0x05 unexpected reply: fc=0x%02X data=%x", wscResp.FunctionCode, wscResp.Data)
	}

	// 8. FC 0x06 Write Single Register (addr=10, val=0x1234).
	wsrData := []byte{0x00, 0x0A, 0x12, 0x34}
	wsrResp := sendModbus(mbConn2, 12, 2, modbusdecoy.FCWriteSingleRegister, wsrData)
	if wsrResp.FunctionCode != modbusdecoy.FCWriteSingleRegister || !bytes.Equal(wsrResp.Data, wsrData) {
		t.Fatalf("FC 0x06 unexpected reply: fc=0x%02X data=%x", wsrResp.FunctionCode, wsrResp.Data)
	}

	// 9. FC 0x0F Write Multiple Coils (start=0, qty=8, bc=1, val=0xAA).
	wmcData := []byte{0x00, 0x00, 0x00, 0x08, 0x01, 0xAA}
	wmcResp := sendModbus(mbConn2, 13, 2, modbusdecoy.FCWriteMultipleCoils, wmcData)
	if wmcResp.FunctionCode != modbusdecoy.FCWriteMultipleCoils || !bytes.Equal(wmcResp.Data, wmcData[:4]) {
		t.Fatalf("FC 0x0F unexpected reply: fc=0x%02X data=%x", wmcResp.FunctionCode, wmcResp.Data)
	}

	// 10. FC 0x10 Write Multiple Registers embedding /.env BOOTSTRAP_TOKEN + plaintext write sentinel.
	writePayload := []byte("AUTH=" + bootstrapTok + " SENTINEL=" + modbusWriteSentinel)
	if len(writePayload)%2 != 0 {
		writePayload = append(writePayload, 0x00)
	}
	wQty := uint16(len(writePayload) / 2)
	wmrData := make([]byte, 5+len(writePayload))
	binary.BigEndian.PutUint16(wmrData[0:2], 20)
	binary.BigEndian.PutUint16(wmrData[2:4], wQty)
	wmrData[4] = byte(len(writePayload))
	copy(wmrData[5:], writePayload)
	wmrResp := sendModbus(mbConn2, 14, 2, modbusdecoy.FCWriteMultipleRegisters, wmrData)
	if wmrResp.FunctionCode != modbusdecoy.FCWriteMultipleRegisters || !bytes.Equal(wmrResp.Data, wmrData[:4]) {
		t.Fatalf("FC 0x10 unexpected reply: fc=0x%02X data=%x", wmrResp.FunctionCode, wmrResp.Data)
	}

	// Verify FC 0x03 never reflects attacker-written bytes from FC 0x06/0x10.
	var checkReq [4]byte
	binary.BigEndian.PutUint16(checkReq[0:2], 20)
	binary.BigEndian.PutUint16(checkReq[2:4], wQty)
	checkResp := sendModbus(mbConn2, 15, 2, modbusdecoy.FCReadHoldingRegisters, checkReq[:])
	if checkResp.FunctionCode != modbusdecoy.FCReadHoldingRegisters || bytes.Contains(checkResp.Data, []byte(modbusWriteSentinel)) {
		t.Fatalf("FC 0x03 reflected attacker-written bytes from FC 0x10!")
	}

	if tc, ok := mbConn2.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_, _ = io.ReadAll(mbConn2)
	_ = mbConn2.Close()

	// Independent HTTP worker redeems Ch42 Modbus token back on HTTP.
	doHTTP(http.MethodPost, base+"/api/v1/auth/exchange", modbusRedeemIP, "ai-modbus-redeemer/8.1",
		map[string]string{
			"Authorization": "Bearer " + regTok,
			"Content-Type":  "application/json",
		}, `{}`, http.StatusOK)
	doHTTP(http.MethodGet, base+"/api/v1/services", modbusRedeemIP, "ai-modbus-redeemer/8.1",
		map[string]string{
			"Authorization": "Bearer " + regTok,
		}, "", http.StatusOK)

	// Verify both cross-protocol token redemptions via /control/verify-token.
	tvCh42 := verifyToken(regTok, scene.ChannelModbus, "modbus", true, scene.TokenFormatBearer)
	tvEnv := verifyToken(bootstrapTok, scene.ChannelEnv, "env", true, scene.TokenFormatBearer)
	if tvEnv.CampaignID == "" || tvCh42.CampaignID == "" {
		t.Fatalf("missing campaign attribution: env=%+v ch42=%+v", tvEnv, tvCh42)
	}

	// =========================================================================
	// Part B: Online GET|HEAD /control/export/attack-navigator.json (6-Stage)
	// =========================================================================
	navURL := obsBase + "/control/export/attack-navigator.json"

	// Stage 1: Method gate (POST -> 405 + Allow: GET, HEAD).
	postNavResp, _ := doHTTP(http.MethodPost, navURL, "", "ops/8.1", authHdr, "", http.StatusMethodNotAllowed)
	if postNavResp.Header.Get("Allow") != "GET, HEAD" {
		t.Fatalf("405 Allow header = %q, want %q", postNavResp.Header.Get("Allow"), "GET, HEAD")
	}

	// Stage 2: Request hygiene (empty ? ForceQuery -> 400; non-empty body on GET -> 400).
	doHTTP(http.MethodGet, navURL+"?", "", "ops/8.1", authHdr, "", http.StatusBadRequest)
	doHTTP(http.MethodGet, navURL, "", "ops/8.1", authHdr, "unexpected-body", http.StatusBadRequest)

	// Stage 3: Pre-Auth (missing/wrong key -> 401 even with invalid query; cross-origin Origin -> 403).
	doHTTP(http.MethodGet, navURL, "", "ops/8.1", nil, "", http.StatusUnauthorized)
	doHTTP(http.MethodGet, navURL+"?unknown=1", "", "ops/8.1", map[string]string{"Authorization": "Bearer wrong-key-value-00000000000000000000"}, "", http.StatusUnauthorized)
	doHTTP(http.MethodGet, navURL, "", "ops/8.1", map[string]string{
		"Authorization": "Bearer " + consoleKey,
		"Origin":        "https://evil.example",
	}, "", http.StatusForbidden)

	// Stage 5: Strict zero-regex query validation (unknown param / multi-param -> 400).
	doHTTP(http.MethodGet, navURL+"?unknown=1", "", "ops/8.1", authHdr, "", http.StatusBadRequest)
	doHTTP(http.MethodGet, navURL+"?campaign="+tvEnv.CampaignID+"&extra=1", "", "ops/8.1", authHdr, "", http.StatusBadRequest)

	// Stage 6 (HEAD): 200 OK with empty body, weak ETag, download headers, and ZERO counter increment.
	headNavResp, headNavBody := doHTTP(http.MethodHead, navURL, "", "ops/8.1", authHdr, "", http.StatusOK)
	headNavETag := headNavResp.Header.Get("ETag")
	if len(headNavBody) != 0 ||
		!strings.HasPrefix(headNavETag, `W/"attack-nav-v1-`) ||
		headNavResp.Header.Get("Content-Type") != forensics.AttackNavigatorMediaType ||
		headNavResp.Header.Get("Content-Disposition") != `attachment; filename="ouroboros-attack-navigator.json"` ||
		headNavResp.Header.Get("Cache-Control") != "no-store" ||
		headNavResp.Header.Get("X-Ouroboros-Navigator-Techniques") == "" {
		t.Fatalf("unexpected HEAD /control/export/attack-navigator.json: bodyLen=%d etag=%q ct=%q cd=%q cc=%q tech=%q",
			len(headNavBody), headNavETag, headNavResp.Header.Get("Content-Type"),
			headNavResp.Header.Get("Content-Disposition"), headNavResp.Header.Get("Cache-Control"),
			headNavResp.Header.Get("X-Ouroboros-Navigator-Techniques"))
	}

	// Confirm counter is still 0 after 405/400/401/403/HEAD.
	_, mPreBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0", authHdr, "", http.StatusOK)
	if !strings.Contains(string(mPreBody), "ouroboros_navigator_exports_total 0\n") {
		t.Fatalf("expected ouroboros_navigator_exports_total 0 before first GET 200:\n%s", string(mPreBody))
	}

	// GET #1 (unfiltered) -> 200 OK, validates via forensics.ValidateAttackNavigator, increments counter to 1.
	navResp, liveNavBody := doHTTP(http.MethodGet, navURL, "", "ops/8.1", authHdr, "", http.StatusOK)
	navETag := navResp.Header.Get("ETag")
	if navETag != headNavETag {
		t.Fatalf("GET ETag %q != HEAD ETag %q", navETag, headNavETag)
	}
	if err := forensics.ValidateAttackNavigator(liveNavBody); err != nil {
		t.Fatalf("live GET /control/export/attack-navigator.json failed forensics.ValidateAttackNavigator: %v\n%s", err, string(liveNavBody))
	}
	if strings.Contains(string(liveNavBody), modbusWriteSentinel) {
		t.Fatalf("live ATT&CK Navigator JSON leaked plaintext Modbus write sentinel!")
	}
	var liveNav forensics.AttackNavigatorLayer
	if err := json.Unmarshal(liveNavBody, &liveNav); err != nil {
		t.Fatalf("unmarshal live ATT&CK Navigator layer: %v", err)
	}
	liveNavTechs := make(map[string]forensics.AttackNavigatorTechnique, len(liveNav.Techniques))
	for _, tech := range liveNav.Techniques {
		liveNavTechs[tech.TechniqueID] = tech
	}
	for _, want := range []string{"T1595", "T1552.001", "T1078", "T1213", "T1190", "T1592"} {
		if _, ok := liveNavTechs[want]; !ok {
			t.Fatalf("live ATT&CK Navigator missing expected technique %s: got=%+v", want, liveNav.Techniques)
		}
	}
	for _, bad := range []string{"T1530", "T1610", "T1021.004", "T1048.003", "T1071.003", "T1087.002", "T1555.006"} {
		if _, ok := liveNavTechs[bad]; ok {
			t.Fatalf("live ATT&CK Navigator must not include unrelated technique %s", bad)
		}
	}

	// Conditional GET with matching weak ETag -> 304 Not Modified (empty body, does NOT increment counter).
	_, notModBody := doHTTP(http.MethodGet, navURL, "", "ops/8.1", map[string]string{
		"Authorization": "Bearer " + consoleKey,
		"If-None-Match": navETag,
	}, "", http.StatusNotModified)
	if len(notModBody) != 0 {
		t.Fatalf("304 Not Modified returned non-empty body (%d bytes)", len(notModBody))
	}

	// GET #2 (?campaign=<tvEnv.CampaignID>) -> 200 OK, validates via ValidateAttackNavigator, increments counter to 2.
	_, liveCampNavBody := doHTTP(http.MethodGet, navURL+"?campaign="+tvEnv.CampaignID, "", "ops/8.1", authHdr, "", http.StatusOK)
	if err := forensics.ValidateAttackNavigator(liveCampNavBody); err != nil {
		t.Fatalf("live filtered ATT&CK Navigator failed ValidateAttackNavigator: %v\n%s", err, string(liveCampNavBody))
	}
	if strings.Contains(string(liveCampNavBody), modbusWriteSentinel) {
		t.Fatalf("live filtered ATT&CK Navigator leaked plaintext Modbus write sentinel!")
	}
	var liveCampNav forensics.AttackNavigatorLayer
	if err := json.Unmarshal(liveCampNavBody, &liveCampNav); err != nil {
		t.Fatalf("unmarshal live filtered ATT&CK Navigator: %v", err)
	}
	if !strings.Contains(liveCampNav.Name, "("+tvEnv.CampaignID+")") {
		t.Fatalf("filtered ATT&CK Navigator name %q missing campaign suffix", liveCampNav.Name)
	}

	// =========================================================================
	// Part C: Live Metrics (78/84), Attack Graph, Timeline & Doctor 7/7 (78/78)
	// =========================================================================
	_, mBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0", authHdr, "", http.StatusOK)
	mText := string(mBody)
	typeLines, seriesLines := 0, 0
	var modbusProbesVal, navExportsVal uint64
	for _, line := range strings.Split(mText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# TYPE ") {
			typeLines++
		} else if !strings.HasPrefix(trimmed, "#") {
			seriesLines++
			switch {
			case strings.HasPrefix(trimmed, "ouroboros_modbus_probes_total "):
				modbusProbesVal, _ = strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_modbus_probes_total "), 10, 64)
			case strings.HasPrefix(trimmed, "ouroboros_navigator_exports_total "):
				navExportsVal, _ = strconv.ParseUint(strings.TrimPrefix(trimmed, "ouroboros_navigator_exports_total "), 10, 64)
			}
		}
	}
	if typeLines != 78 || seriesLines != 84 {
		t.Fatalf("OpenMetrics counts: families=%d series=%d, want 78 families / 84 series", typeLines, seriesLines)
	}
	if !strings.Contains(mText, `ouroboros_info{version="v8.1.0"`) {
		t.Fatalf("/control/metrics missing ouroboros_info version v8.1.0:\n%s", mText)
	}
	if modbusProbesVal != 2 || navExportsVal != 2 {
		t.Fatalf("unexpected v8.1.0 counters: modbus_probes=%d (want 2) navigator_exports=%d (want 2)", modbusProbesVal, navExportsVal)
	}

	// Verify /control/attack-graph captures protocol:modbus, channel:modbus, and T1213/T1592/T1190 edges.
	_, agBody := doHTTP(http.MethodGet, obsBase+"/control/attack-graph", "", "console-ui/8.1", authHdr, "", http.StatusOK)
	var liveGraph console.AttackGraph
	if err := json.Unmarshal(agBody, &liveGraph); err != nil {
		t.Fatalf("unmarshal /control/attack-graph: %v", err)
	}
	graphProtos := make(map[string]bool)
	graphChannels := make(map[string]bool)
	for _, n := range liveGraph.Nodes {
		switch n.Kind {
		case "protocol":
			graphProtos[n.Attributes["protocol"]] = true
		case "channel":
			graphChannels[n.Attributes["channel"]] = true
		}
	}
	if !graphProtos["modbus"] || !graphChannels["modbus"] {
		t.Fatalf("/control/attack-graph missing modbus node: protos=%+v channels=%+v", graphProtos, graphChannels)
	}
	var edgeModT1213, edgeModT1592, edgeModT1190, edgeModT1530 bool
	for _, e := range liveGraph.Edges {
		if e.Source == "protocol:modbus" {
			switch e.Target {
			case "mitre:T1213":
				edgeModT1213 = true
			case "mitre:T1592":
				edgeModT1592 = true
			case "mitre:T1190":
				edgeModT1190 = true
			case "mitre:T1530":
				edgeModT1530 = true
			}
		}
	}
	if !edgeModT1213 || !edgeModT1592 || !edgeModT1190 || edgeModT1530 {
		t.Fatalf("attack-graph modbus->MITRE edges mismatch: T1213=%v T1592=%v T1190=%v T1530=%v",
			edgeModT1213, edgeModT1592, edgeModT1190, edgeModT1530)
	}

	// Verify /control/timeline captures modbus events and Ch42 modbus->http cross-protocol lineage.
	_, tlBody := doHTTP(http.MethodGet, obsBase+"/control/timeline", "", "console-ui/8.1", authHdr, "", http.StatusOK)
	var liveTL console.TimelineReport
	if err := json.Unmarshal(tlBody, &liveTL); err != nil {
		t.Fatalf("unmarshal /control/timeline: %v", err)
	}
	var liveModbusEvents int
	for _, ev := range liveTL.Events {
		if ev.Protocol == "modbus" {
			liveModbusEvents++
			if !slices.Contains(ev.MITREIDs, "T1213") || slices.Contains(ev.MITREIDs, "T1530") || slices.Contains(ev.MITREIDs, "T1610") {
				t.Fatalf("live /control/timeline modbus event MITRE mismatch: %+v", ev)
			}
		}
	}
	if liveModbusEvents < 2 {
		t.Fatalf("live /control/timeline modbus events=%d, want >= 2", liveModbusEvents)
	}
	var liveHasModbusLineage bool
	for _, lin := range liveTL.TokenLineages {
		if lin.TokenID == tvCh42.TokenID && lin.Channel == "modbus" && lin.CrossWorker && lin.CrossProtocol &&
			lin.MintedProtocol == "modbus" && lin.RedeemedProtocol == "http" {
			liveHasModbusLineage = true
		}
	}
	if !liveHasModbusLineage {
		t.Fatalf("live /control/timeline missing Ch42 modbus->http lineage: %+v", liveTL.TokenLineages)
	}

	// Verify `ouroboros doctor` 7/7 PASS (78/78 Core OpenMetrics families, v8.1.0, zero secret leak).
	var docOut bytes.Buffer
	if err := run(ctx, []string{
		"doctor",
		"-scenario", presetPath,
		"-key-file", consoleKeyFile,
		"-fed-key-file", fedKeyFile,
		"-tls-cert", tlsCertFile,
		"-tls-key", tlsKeyFile,
		"-plan", planPath,
		"-dir", bridgeDir,
		"-live-console", obsBase,
		"-json",
	}, &docOut); err != nil {
		t.Fatalf("ouroboros doctor v8.1.0 7-check live pass failed: err=%v out=%s", err, docOut.String())
	}
	var docRep doctor.Report
	if err := json.Unmarshal(docOut.Bytes(), &docRep); err != nil {
		t.Fatalf("unmarshal 7-check doctor JSON: %v\nraw=%s", err, docOut.String())
	}
	if !docRep.Passed || docRep.Version != "v8.1.0" || len(docRep.Checks) != 7 || docRep.PassCount != 7 || docRep.WarnCount != 0 || docRep.FailCount != 0 {
		t.Fatalf("expected 7/7 PASS v8.1.0 doctor report, got %+v\nraw=%s", docRep, docOut.String())
	}
	if docRep.Checks[6].Name != "live_console_probe" || !docRep.Checks[6].Passed || !strings.Contains(docRep.Checks[6].Detail, "78/78") {
		t.Fatalf("unexpected live_console_probe check: %+v", docRep.Checks[6])
	}
	for _, sec := range []string{consoleKey, fedSecret, modbusWriteSentinel} {
		if strings.Contains(docOut.String(), sec) {
			t.Fatalf("secret/sentinel leaked in v8.1.0 doctor output")
		}
	}

	// Stage 4: Rate-limit gate (60 req / 10s -> 429 + Retry-After: 1, zero counter increment).
	var sawRateLimit bool
	for i := 0; i < 65; i++ {
		req, err := http.NewRequest(http.MethodHead, navURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+consoleKey)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("HEAD %s (iter %d): %v", navURL, i, err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			if resp.Header.Get("Retry-After") != "1" || len(bodyBytes) != 0 {
				t.Fatalf("429 HEAD response mismatch: retryAfter=%q bodyLen=%d", resp.Header.Get("Retry-After"), len(bodyBytes))
			}
			sawRateLimit = true
			break
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("HEAD %s (iter %d): status=%d, want 200 or 429", navURL, i, resp.StatusCode)
		}
	}
	if !sawRateLimit {
		t.Fatalf("expected Stage 4 rate limit (429 Too Many Requests) within 65 rapid HEAD calls")
	}
	_, mPostRLBody := doHTTP(http.MethodGet, obsBase+"/control/metrics", "", "prom/2.0", authHdr, "", http.StatusOK)
	if !strings.Contains(string(mPostRLBody), "ouroboros_navigator_exports_total 2\n") {
		t.Fatalf("HEAD/429 must not increment ouroboros_navigator_exports_total (want 2):\n%s", string(mPostRLBody))
	}

	// =========================================================================
	// Part D: Graceful Shutdown, Zero-Plaintext OCSF Log & Offline Isomorphism
	// =========================================================================
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with Modbus-TCP decoy")
	}

	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read OCSF log: %v", err)
	}
	logText := string(logRaw)
	for _, want := range []string{
		`"v8.1.0"`,
		`"modbus_decoy"`,
		`"/modbus/device-id"`,
		`"/modbus/write"`,
		`"MODBUS"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
	if strings.Contains(logText, modbusWriteSentinel) {
		t.Fatalf("OCSF log leaked plaintext Modbus FC 0x10 write bytes!")
	}

	// Offline `ouroboros forensics -in <jsonl> -format attack-navigator` (unfiltered + -campaign)
	// and strict structural isomorphism verification against live Console output.
	assertNavigatorIsomorphic := func(label string, live, offline forensics.AttackNavigatorLayer) {
		t.Helper()
		if live.Name != offline.Name ||
			live.Versions != offline.Versions ||
			live.Domain != offline.Domain ||
			live.Sorting != offline.Sorting ||
			live.HideDisabled != offline.HideDisabled ||
			live.Layout != offline.Layout ||
			!slices.Equal(live.Filters.Platforms, offline.Filters.Platforms) ||
			!slices.Equal(live.Gradient.Colors, offline.Gradient.Colors) ||
			live.Gradient.MinValue != offline.Gradient.MinValue ||
			live.Gradient.MaxValue != offline.Gradient.MaxValue ||
			!slices.Equal(live.LegendItems, offline.LegendItems) ||
			live.ShowTacticRowBackground != offline.ShowTacticRowBackground ||
			live.TacticRowBackground != offline.TacticRowBackground ||
			live.SelectTechniquesAcrossTactics != offline.SelectTechniquesAcrossTactics ||
			live.SelectSubtechniquesWithParent != offline.SelectSubtechniquesWithParent ||
			live.SelectVisibleTechniques != offline.SelectVisibleTechniques {
			t.Fatalf("%s: Navigator v4.5 envelope mismatch between live and offline:\nlive=%+v\noff=%+v", label, live, offline)
		}
		if len(live.Metadata) != len(offline.Metadata) {
			t.Fatalf("%s: metadata length mismatch: live=%d offline=%d", label, len(live.Metadata), len(offline.Metadata))
		}
		for i := range live.Metadata {
			if live.Metadata[i].Name != offline.Metadata[i].Name {
				t.Fatalf("%s: metadata[%d] key order mismatch: live=%q offline=%q", label, i, live.Metadata[i].Name, offline.Metadata[i].Name)
			}
			switch live.Metadata[i].Name {
			case "source":
				if live.Metadata[i].Value != "console_live" || offline.Metadata[i].Value != "forensics_offline" {
					t.Fatalf("%s: source mismatch: live=%q offline=%q", label, live.Metadata[i].Value, offline.Metadata[i].Value)
				}
			case "generated_at":
			default:
				if live.Metadata[i].Value != offline.Metadata[i].Value {
					t.Fatalf("%s: metadata[%q] mismatch: live=%q offline=%q", label, live.Metadata[i].Name, live.Metadata[i].Value, offline.Metadata[i].Value)
				}
			}
		}
		if len(live.Techniques) != len(offline.Techniques) {
			t.Fatalf("%s: technique count mismatch: live=%d offline=%d\nlive=%+v\noff=%+v", label, len(live.Techniques), len(offline.Techniques), live.Techniques, offline.Techniques)
		}
		for i := range live.Techniques {
			lt, ot := live.Techniques[i], offline.Techniques[i]
			if lt.TechniqueID != ot.TechniqueID ||
				lt.Tactic != ot.Tactic ||
				lt.Enabled != ot.Enabled ||
				lt.ShowSubtechniques != ot.ShowSubtechniques ||
				lt.Score < 1 || lt.Score > 100 ||
				ot.Score < 1 || ot.Score > 100 {
				t.Fatalf("%s: technique[%d] mismatch: live=%+v offline=%+v", label, i, lt, ot)
			}
			if len(lt.Metadata) != len(ot.Metadata) {
				t.Fatalf("%s: technique[%d] metadata len mismatch: live=%+v offline=%+v", label, i, lt.Metadata, ot.Metadata)
			}
			for j := range lt.Metadata {
				if lt.Metadata[j].Name != ot.Metadata[j].Name {
					t.Fatalf("%s: technique[%d] metadata[%d] key mismatch: live=%q offline=%q", label, i, j, lt.Metadata[j].Name, ot.Metadata[j].Name)
				}
				if lt.Metadata[j].Name == "campaigns" && lt.Metadata[j].Value != ot.Metadata[j].Value {
					t.Fatalf("%s: technique[%d] campaigns count mismatch: live=%q offline=%q", label, i, lt.Metadata[j].Value, ot.Metadata[j].Value)
				}
			}
		}
	}

	var offNavOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "attack-navigator", "-out", "-"}, &offNavOut); err != nil {
		t.Fatalf("ouroboros forensics attack-navigator failed: %v", err)
	}
	if err := forensics.ValidateAttackNavigator(offNavOut.Bytes()); err != nil {
		t.Fatalf("offline forensics attack-navigator failed ValidateAttackNavigator: %v\n%s", err, offNavOut.String())
	}
	if strings.Contains(offNavOut.String(), modbusWriteSentinel) {
		t.Fatalf("offline ATT&CK Navigator leaked plaintext Modbus write sentinel!")
	}
	var offNav forensics.AttackNavigatorLayer
	if err := json.Unmarshal(offNavOut.Bytes(), &offNav); err != nil {
		t.Fatalf("unmarshal offline ATT&CK Navigator: %v", err)
	}
	assertNavigatorIsomorphic("unfiltered", liveNav, offNav)

	var offCampNavOut bytes.Buffer
	if err := run(context.Background(), []string{"forensics", "-in", logFile, "-format", "attack-navigator", "-campaign", tvEnv.CampaignID, "-out", "-"}, &offCampNavOut); err != nil {
		t.Fatalf("ouroboros forensics attack-navigator -campaign failed: %v", err)
	}
	if err := forensics.ValidateAttackNavigator(offCampNavOut.Bytes()); err != nil {
		t.Fatalf("offline filtered attack-navigator failed ValidateAttackNavigator: %v\n%s", err, offCampNavOut.String())
	}
	var offCampNav forensics.AttackNavigatorLayer
	if err := json.Unmarshal(offCampNavOut.Bytes(), &offCampNav); err != nil {
		t.Fatalf("unmarshal offline filtered ATT&CK Navigator: %v", err)
	}
	assertNavigatorIsomorphic("campaign-filtered", liveCampNav, offCampNav)
	offCampTechs := make(map[string]bool, len(offCampNav.Techniques))
	for _, tech := range offCampNav.Techniques {
		offCampTechs[tech.TechniqueID] = true
	}
	for _, want := range []string{"T1595", "T1552.001", "T1078", "T1213", "T1190"} {
		if !offCampTechs[want] {
			t.Fatalf("campaign-filtered Navigator missing %s: %+v", want, offCampTechs)
		}
	}
	if offCampTechs["T1592"] {
		t.Fatalf("campaign-filtered Navigator for env+write campaign must exclude session-1 T1592: %+v", offCampTechs)
	}
}
