package renewio

import (
	"bytes"
	"maps"
	"testing"
)

// FuzzZip checks the canonical STORE writer and round trip on complete
// synthetic batches. Member contents are opaque here. Semantic validation is
// the responsibility of the caller in internal/renew.
func FuzzZip(f *testing.F) {
	for i := 0; i < maxFlows; i++ {
		f.Add(uint8(i), uint8(i), []byte("trial"))
	}
	f.Add(uint8(0), uint8(0), []byte{})
	f.Add(uint8(7), uint8(5), bytes.Repeat([]byte("x"), maxPart))
	f.Add(uint8(3), uint8(1), bytes.Repeat([]byte("x"), maxPart+1))
	f.Fuzz(func(t *testing.T, n, at uint8, payload []byte) {
		files := example(int(n)%maxFlows + 1)
		_, keys := layout(len(files))
		key := keys[int(at)%len(keys)]
		files[key] = payload
		raw, err := Pack(files)
		if len(payload) == 0 || len(payload) > maxPart {
			if err == nil || raw != nil {
				t.Fatal("unexpected member size accepted")
			}
			return
		}
		if err != nil || len(raw) > maxZip {
			t.Fatal("canonical output failed", err)
		}
		loaded, e := Unpack(raw)
		if e != nil || !maps.EqualFunc(files, loaded, bytes.Equal) {
			t.Fatal("member mismatch", e)
		}
		again, e := Pack(loaded)
		if e != nil || !bytes.Equal(raw, again) {
			t.Fatal("ZIP not stable across reads")
		}
		// The writer emits a fixed end record without a comment. Incomplete
		// transfers must not return partial files. Only test the outer tail.
		cut := 1 + int(at)%8
		if partial, e := Unpack(raw[:len(raw)-cut]); e == nil || partial != nil {
			t.Fatal("partial batch")
		}
	})
}
