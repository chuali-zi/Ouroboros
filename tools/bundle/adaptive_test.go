package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestAdaptivePagesAndPlatforms(t *testing.T) {
	flat, e := flatAssessment()
	if e != nil {
		t.Fatal(e)
	}
	for _, page := range [][]byte{assessment, flat} {
		if !bytes.Contains(page, []byte("connect-src 'none'")) || bytes.Contains(page, []byte("https://")) || bytes.Contains(page, []byte("http://")) {
			t.Fatal("offline checklist cannot include external services")
		}
		for _, tag := range []string{"style", "script"} {
			_, next, ok := bytes.Cut(page, []byte("<"+tag+">"))
			inner, _, end := bytes.Cut(next, []byte("</"+tag+">"))
			sum := sha256.Sum256(inner)
			if !ok || !end || !bytes.Contains(page, []byte("'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")) {
				t.Fatalf("content policy mismatch for %s", tag)
			}
		}
	}
	if !bytes.Contains(flat, []byte("href=\"adapt.html\"")) || bytes.Contains(flat, []byte("../product/")) {
		t.Fatal("bad native layout")
	}
	for _, os := range targets {
		for _, app := range []string{"adapt", "ouroboros", "rotation"} {
			got := releaseFile(os, app)
			if strings.TrimSuffix(got, ".exe") != app || strings.HasPrefix(os, "windows-") != strings.HasSuffix(got, ".exe") {
				t.Fatal(os, got)
			}
		}
	}
}
