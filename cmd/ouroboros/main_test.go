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
	file := filepath.Join(dir, "copy.json")
	if e := os.WriteFile(file, config.Workshop, 0600); e != nil {
		t.Fatal(e)
	}
	for _, v := range []struct {
		cmd     string
		ok      bool
		include string
	}{
		{"help", true, "loopback-only"}, {"version", true, version}, {"check", true, "192 tickets"},
		{"check -writes 0", true, "writes=0"}, {"check -steps 2", false, ""}, {"serve -console off -key-file missing -listen 127.0.0.1:0", false, ""},
		{"unknown", false, ""}, {"check -unknown", false, ""}, {"check unexpected", false, ""}, {"check -sessions 0", false, ""},
		{"demo -out -", true, "DEMO-01"}, {"demo extra", false, ""},
	} {
		var b bytes.Buffer
		ctx, stop := context.WithCancel(context.Background())
		stop()
		err := run(ctx, strings.Fields(v.cmd), &b)
		if (err == nil) != v.ok || !strings.Contains(b.String(), v.include) {
			t.Errorf("%s, %v", v.cmd, err)
		}
	}
	if err := run(context.Background(), []string{"check", "-scenario", file}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	demo := filepath.Join(dir, "sample.html")
	args := []string{"demo", "-out", demo}
	if err := run(context.Background(), args, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(demo)
	if err != nil || !bytes.Contains(raw, []byte("DEMO-02")) {
		t.Fatal("missing offline recording")
	}
	if err := run(context.Background(), args, &bytes.Buffer{}); err == nil {
		t.Fatal("overwrote existing export")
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
		t.Fatal("key exposed", e)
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
