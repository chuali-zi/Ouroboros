package main

import (
	"bytes"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
)

func TestOnlyPublicObservation(t *testing.T) {
	root := os.DirFS("../..")
	disk := fstest.MapFS{}
	for _, pattern := range []string{"examples/adapt/*", "examples/observe/handover.jsonl"} {
		names, e := fs.Glob(root, pattern)
		if e != nil {
			t.Fatal(e)
		}
		for _, name := range names {
			raw, e := fs.ReadFile(root, name)
			if e != nil {
				t.Fatal(e)
			}
			disk[name] = &fstest.MapFile{Data: raw}
		}
	}
	for _, name := range []string{"examples/observe/report.html", "examples/observe/events.jsonl", "examples/observe/local.jsonl"} {
		disk[name] = &fstest.MapFile{Data: []byte("SYNTHETIC-PRIVATE")}
	}
	files, e := observedExample(disk)
	if e != nil || len(files) != 3 {
		t.Fatalf("unexpected sample: %v", e)
	}
	for _, item := range files {
		if bytes.Contains(item.Data, []byte("SYNTHETIC-PRIVATE")) {
			t.Fatal("local file in kit")
		}
	}
	if checksum(files[1].Data) != "c24a7a79370863f1ed30bbd30fb95555ae33dcc106184b4fd1e0d3f474185330" ||
		!bytes.Contains(files[2].Data, []byte("跨班观测记录")) {
		t.Fatal("changed public demonstration")
	}
	disk["examples/observe/handover.jsonl"].Data = append(disk["examples/observe/handover.jsonl"].Data, '\n')
	if _, e = observedExample(disk); e == nil {
		t.Fatal("accepted a non-canonical sample")
	}
}
