package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

func TestReviewEvidence(t *testing.T) {
	const file = "lab/fixtures/compare.sha256"
	disk := fstest.MapFS{}
	var b strings.Builder
	for _, d := range []string{"workflow", "feedback", "routing", "chain"} {
		for _, m := range []string{"Qwen3-0.6B-Q8_0", "Qwen3-1.7B-Q8_0", "qwen2.5-1.5b-instruct-q4_k_m"} {
			name := fmt.Sprintf("results/%s/%s-%s.jsonl", d, d, m)
			data := []byte("example " + name)
			disk["lab/"+name] = &fstest.MapFile{Data: data}
			fmt.Fprintf(&b, "%s  %s\n", checksum(data), name)
		}
	}
	body := b.String()
	disk[file] = &fstest.MapFile{Data: []byte(body)}
	v, err := evidence(disk)
	if err != nil || len(v) != 13 {
		t.Fatalf("recordings missing %v", err)
	}
	for _, f := range v {
		raw, err := fs.ReadFile(disk, f.Name)
		if err != nil || !bytes.Equal(raw, f.Data) {
			t.Fatalf("unexpected recording %s", f.Name)
		}
	}
	first, remaining, _ := strings.Cut(body, "\n")
	for _, input := range []string{
		"", remaining, body + first + "\n",
		strings.Replace(body, "/workflow/", "/routing/", 1),
		strings.Replace(body, "results/workflow", "../workflow", 1),
		strings.Replace(body, ".jsonl", ".bin", 1),
		strings.Repeat("0", 64) + body[64:],
	} {
		disk[file] = &fstest.MapFile{Data: []byte(input)}
		if _, err = evidence(disk); err == nil {
			t.Fatalf("bad manifest accepted")
		}
	}
}

func TestReviewLinks(t *testing.T) {
	s := string(entry)
	for _, link := range []string{"product/adapt.html", "report/assessment.html", "product/Ouroboros.html", "product/recap.html", "product/cycles.html", "product/cycles.html#deep", "product/plan.html", "product/studio.html", "product/observation.html", "lab/compare.html", "lab/context.html", "product/renew.html", "lab/handover.html", "examples/observe/report.html", "research/index.html", "docs/brief.html", "docs/brief.html#depth"} {
		if !strings.Contains(s, `href="`+link+`"`) {
			t.Errorf("missing entry point %s", link)
		}
	}
	if strings.Contains(s, "<script") || strings.Contains(s, "https://") || strings.Contains(s, "http://") || !strings.Contains(s, "connect-src 'none'") {
		t.Fatal("index must be local")
	}
}

func TestPairedReviewSources(t *testing.T) {
	var page bytes.Buffer
	disk := fstest.MapFS{}
	const study = "contextfit"
	const first = "lab/results/contextfit/contextfit-Qwen3-0.6B-Q8_0.jsonl"
	for _, path := range []string{
		"lab/docs/contextfit-protocol.md", "lab/results/contextfit.md", first,
		"lab/results/contextfit/contextfit-Qwen3-1.7B-Q8_0.jsonl",
		"lab/results/contextfit/contextfit-qwen2.5-1.5b-instruct-q4_k_m.jsonl",
	} {
		b := []byte("example " + path)
		disk[path] = &fstest.MapFile{Data: b}
		page.WriteString(checksum(b))
		page.WriteByte('\n')
	}
	disk["lab/results/contextfit/unreviewed.jsonl"] = &fstest.MapFile{Data: []byte("private")}
	files, err := studyFiles(disk, study, page.Bytes())
	if err != nil || len(files) != 5 {
		t.Fatalf("incomplete study: %v", err)
	}
	for _, f := range files {
		if strings.Contains(f.Name, "unreviewed") || !bytes.Equal(f.Data, disk[f.Name].Data) {
			t.Fatal("unexpected study file", f.Name)
		}
	}
	if _, err = studyFiles(disk, "../contextfit", page.Bytes()); err == nil {
		t.Fatal("accepted unknown study")
	}
	disk[first].Data[0] ^= 1
	if _, err = studyFiles(disk, study, page.Bytes()); err == nil {
		t.Fatal("accepted changed recording")
	}
	delete(disk, first)
	if _, err = studyFiles(disk, study, page.Bytes()); err == nil {
		t.Fatal("accepted missing recording")
	}
}
