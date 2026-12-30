package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/config"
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
		{"version", true, "Ouroboros v2.5.0"},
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
	if !strings.Contains(out, "Target:") || !strings.Contains(out, "Observer (loopback-only):") || !strings.Contains(out, "SSH Decoy:") || !strings.Contains(out, "Epoch MTD:") || !strings.Contains(out, "Telemetry Log (OCSF):") || !strings.Contains(out, "(HMAC-SHA256 signed)") {
		t.Fatalf("unexpected serve output: %s", out)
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
