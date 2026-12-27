package main

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"testing/fstest"
)

func TestFixedInputs(t *testing.T) {
	files := fstest.MapFS{}
	var manifest string
	for _, f := range []string{"docs/study-protocol.md", "fixtures/study-v1.txt", "fixtures/workshop-v4.json", "internal/filing/forms.csv", "scenarios/archive-deep.json", "scenarios/archive-one.json", "scenarios/archive-three.json"} {
		b := []byte(f + "\n")
		files[f] = &fstest.MapFile{Data: b}
		manifest += fmt.Sprintf("%x  %s\n", sha256.Sum256(b), f)
	}
	files["fixtures/SHA256SUMS"] = &fstest.MapFile{Data: []byte(manifest)}
	files["docs/study-findings.md"] = &fstest.MapFile{Data: []byte("later")}
	if e := checkInputs(files); e != nil {
		t.Fatal(e)
	}
	a := files["docs/study-protocol.md"]
	files["docs/study-protocol.md"] = &fstest.MapFile{Data: []byte("changed")}
	if checkInputs(files) == nil {
		t.Fatal("accepted changed protocol")
	}
	files["docs/study-protocol.md"] = a
	files["fixtures/other-v1.txt"] = a
	if checkInputs(files) == nil {
		t.Fatal("unregistered fixture accepted")
	}
	delete(files, "fixtures/other-v1.txt")
	delete(files, "internal/filing/forms.csv")
	if checkInputs(files) == nil {
		t.Fatal("missing register accepted")
	}
}
