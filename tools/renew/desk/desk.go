// Package desk holds only approved examples and one eligible synthetic ZIP.
// Native tests cover transitions without requiring a browser.
package desk

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/intake"
	"github.com/chuali-zi/Ouroboros/internal/renew"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

var files = [...]struct {
	key, name, digest string
	events            bool
}{
	{"match", "adapt/mine-branches.csv", "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29", false},
	{"routes", "adapt/mine-loads.csv", "737e3ce140ed8bee001907b4de93f4f4725b666d9cad449bbe5c97eae67685a0", false},
	{"mixed", "adapt/mixed-fields.json", "81d23425493681b870d45d694afbcb8daa1f8e2711e31410418cdc5383939d8e", false},
	{"missing", "renew/mine-limited.csv", "8a9eda810b9793a21289c0fe4c2e62f06cb081a7b41459cb7a65b2db232eac9f", false},
	{"sequence", "intake/mine-sequence.csv", "205c9fde084fb1695d5c4e3c769a00b343fc615855fffdfbb810560b80ec31ae", true},
	{"time", "intake/mine-time.csv", "83189f15518da07b1cedb08c5eb02dbc6173130f49818f26d5e1302b65665e7f", true},
	{"codes", "intake/mine-codes.csv", "bbb67be091b6a07bb60076b9312fc536cf1c37e949eb3bb378c8cf7d2aa17fa6", true},
	{"mapping", "intake/mine-mapping.json", "47e12521b200ed0fe81e0212d7502a0ff18190faf5f45f0a404b1fdabd80a102", false},
	{"nine", "intake/mine-nine.csv", "b71397263230d8681a5f10b67e1cedb9f3b462c3a809f85eea06a1ffd8a69d6c", true},
	{"twelve", "intake/mine-twelve.csv", "83b9bfbc935d7c98a10221c6b87ba1fc9e42d8dc7d0e8eb273015c77034b43ac", true},
	{"private", "intake/mine-private.csv", "dca77bc39d53ece9ebbfa26e4f4433c07bfe8ee88c74850dd6c30605d85c8764", true},
}

const Examples = len(files)
const Limit = 16 << 10

var ErrExamples = errors.New("内置合成示例未通过核验")
var ErrInput = errors.New("请选择完整旧批次与新样本，再进行复核")

func verified(raw []byte, i int) bool {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) == files[i].digest
}

func Load(source fs.FS) ([][]byte, error) {
	var list [][]byte
	for i, x := range files {
		f, e := source.Open(x.name)
		if e != nil {
			return nil, ErrExamples
		}
		raw, e := io.ReadAll(io.LimitReader(f, Limit+1))
		_ = f.Close()
		if e != nil || !verified(raw, i) {
			return nil, ErrExamples
		}
		list = append(list, raw)
	}
	return list, nil
}

type Desk struct {
	base     renewio.Files
	samples  [][]byte
	download []byte
}

func New(all [][]byte) (*Desk, error) {
	if len(all) != Examples {
		return nil, ErrExamples
	}
	var d Desk
	for i, raw := range all {
		if !verified(raw, i) {
			return nil, ErrExamples
		}
		d.samples = append(d.samples, bytes.Clone(raw))
	}
	r, base, e := renew.Run(d.samples[0], nil, renew.Options{})
	if e != nil || !r.Exportable || len(r.After) != 2 {
		return nil, ErrExamples
	}
	d.base = base
	return &d, nil
}

// Example returns one of the two pinned public exercise files. It never
// reads the current result, an imported CSV or a private mapping.
func (d *Desk) Example(key string) []byte {
	if d != nil && len(d.samples) == Examples && (key == "codes" || key == "mapping") {
		for i, f := range files {
			if f.key == key {
				return bytes.Clone(d.samples[i])
			}
		}
	}
	return nil
}

func (d *Desk) Compare(base string, old []byte, sample string, raw []byte, variant int, events bool) (renew.Report, error) {
	return d.Review(base, old, sample, raw, renew.Options{Variant: variant, Events: events})
}

// CompareMapped always consumes a local CSV and a non-empty local codebook
// together. A missing codebook must not fall back to the regular adapter.
func (d *Desk) CompareMapped(base string, old, raw, mapping []byte, variant int) (renew.Report, error) {
	if mapping == nil {
		d.Clear()
		return renew.Report{}, ErrInput
	}
	return d.Review(base, old, "upload", raw, renew.Options{Variant: variant, Events: true, Mapping: mapping})
}

func (d *Desk) baseline(base string, old []byte) (renewio.Files, error) {
	if base != "zip" && len(old) != 0 {
		return nil, ErrInput
	}
	switch base {
	case "none":
		return nil, nil
	case "demo":
		return d.base, nil
	case "zip":
		return renewio.Unpack(old)
	default:
		return nil, ErrInput
	}
}

// Review uses the same input, including any local codebook, for the full
// batch and the optional whole-order check. Presets own their input mode.
func (d *Desk) Review(base string, old []byte, sample string, raw []byte, opt renew.Options) (renew.Report, error) {
	d.Clear()
	if d == nil || len(d.samples) != Examples || len(raw) > adapt.MaxBytes || len(old) > 600<<10 {
		return renew.Report{}, ErrInput
	}
	if opt.Mapping != nil && (sample != "upload" || !opt.Events || len(opt.Mapping) == 0 || len(opt.Mapping) > intake.MaxMapping) {
		return renew.Report{}, ErrInput
	}
	prior, e := d.baseline(base, old)
	if e != nil {
		return renew.Report{}, e
	}
	if sample != "upload" {
		if len(raw) > 0 || sample == "mapping" {
			return renew.Report{}, ErrInput
		}
		for i, f := range files {
			if sample == f.key {
				raw = d.samples[i]
				opt.Events = f.events
				if sample == "codes" {
					opt.Mapping = d.Example("mapping")
				}
				break
			}
		}
	}
	if len(raw) == 0 || (opt.Sensitivity || opt.Minimize) && !opt.Events {
		return renew.Report{}, ErrInput
	}
	r, generated, e := renew.Run(raw, prior, opt)
	if e != nil {
		return renew.Report{}, e
	}
	if r.Exportable {
		b, e := renewio.Pack(generated)
		if e != nil {
			return renew.Report{}, e
		}
		d.download = b
	}
	return r, nil
}

func (d *Desk) Clear() {
	if d != nil {
		clear(d.download)
		d.download = nil
	}
}

func (d *Desk) ZIP() []byte {
	if d == nil {
		return nil
	}
	return bytes.Clone(d.download)
}
