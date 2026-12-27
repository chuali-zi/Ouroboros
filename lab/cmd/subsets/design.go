package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
)

const (
	all      = (1 << 9) - 1
	two      = "dual"
	one      = "specific"
	generic  = "generic"
	fallback = "basic"
	rejected = "rejected"
)

type design struct {
	name, file, pin string
	majorPump       bool
}

var experiments = []design{
	{"异序", "mine-branches.csv", "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29", true},
	{"同序异档", "mine-loads.csv", "737e3ce140ed8bee001907b4de93f4f4725b666d9cad449bbe5c97eae67685a0", false},
}

func digest(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

type source struct {
	design
	records [][]string
	// One bit per ticket, in first occurrence order. Each event refers to
	// the same bit as all other events on that ticket, across shuffled rows.
	bits                []int
	pumpMask, majorMask int
}

func load(root string, d design) (source, error) {
	s := source{design: d}
	raw, err := os.ReadFile(filepath.Join(root, d.file))
	if err != nil {
		return s, err
	}
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	if digest(raw) != d.pin {
		return s, errors.New("unexpected public sample")
	}
	s.records, err = csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		return s, err
	}
	ids := map[string]int{}
	for _, r := range s.records[1:] {
		bit, exists := ids[r[2]]
		pump := r[3] == "井下排水泵" || r[3] == "排水泵"
		if !exists {
			bit = 1 << len(ids)
			ids[r[2]] = bit
			if pump {
				s.pumpMask |= bit
			}
			if pump == d.majorPump {
				s.majorMask |= bit
			}
		}
		if (s.pumpMask&bit != 0) != pump || !pump && r[3] != "矿用自卸车" && r[3] != "矿卡" {
			return s, errors.New("unexpected equipment group")
		}
		s.bits = append(s.bits, bit)
	}
	if len(ids) != 9 || bits.OnesCount(uint(s.majorMask)) != 6 {
		return s, errors.New("expected six and three orders")
	}
	return s, nil
}

func (s source) subset(mask int) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write(s.records[0])
	for i, bit := range s.bits {
		if bit&mask != 0 {
			w.Write(s.records[i+1])
		}
	}
	w.Flush()
	return b.Bytes()
}

type counts struct{ major, minor int }

func (c counts) n() int            { return c.major + c.minor }
func (c counts) both() bool        { return c.major >= 3 && c.minor >= 3 }
func (c counts) combinations() int { return choose(6, c.major) * choose(3, c.minor) }
func choose(n, k int) int {
	if k < 0 || k > n {
		return 0
	}
	result := 1
	for j := 1; j <= k; j++ {
		result = result * (n - j + 1) / j
	}
	return result
}

func (s source) support(mask int) counts {
	return counts{bits.OnesCount(uint(mask & s.majorMask)), bits.OnesCount(uint(mask &^ s.majorMask))}
}

func (d design) equipment(c counts) (pumps, trucks int) {
	if d.majorPump {
		return c.major, c.minor
	}
	return c.minor, c.major
}

// Independent expectations for these two inventories only. Different paths
// need 2/3 coverage. Identical paths can reach the path threshold before
// either equipment category has earned three independent tickets.
func (d design) prediction(c counts) string {
	if c.both() {
		return two
	}
	larger := max(c.major, c.minor)
	if d.majorPump {
		if larger >= 3 && larger*3 >= c.n()*2 {
			return one
		}
		return fallback
	}
	if c.n() < 3 {
		return fallback
	}
	if larger >= 3 {
		return one
	}
	return generic
}

// The six drainage orders on the distinct route split evenly between two
// shifts. Losing even one of them destroys support for that configuration.
// The common-route example needs only three orders per stable equipment bin.
func (d design) mayReuse(c counts) bool { return c.both() && (!d.majorPump || c.major == 6) }

type flow struct {
	Index                                   int
	Industry, Process, Assets, Load, Shifts string
	Equipment, Stages, Notes                []string
	Scenario                                string `json:"scenario_sha256"`
	Review                                  string `json:"review_sha256"`
}

// Match against explicit human labels, not the old array position, the
// renewal decision, source identifiers, or a guessed load/shift combination.
func (d design) class(f flow) string {
	if f.Industry != "矿业" || f.Process != "多张工单一致的环节顺序" || f.Assets != "至少三张不同工单支持的类别" || len(f.Equipment) != 1 {
		return ""
	}
	name := f.Equipment[0]
	steps := []string{"班次交接", "设备巡检", "交接归档"}
	switch name {
	case "排水泵组":
		if d.majorPump {
			steps = []string{"班次交接", "设备巡检", "排水复核", "交接归档"}
		}
	case "矿用运输车":
		if d.majorPump {
			steps = []string{"班次交接", "运输交接", "交接归档"}
		}
	default:
		return ""
	}
	if slices.Equal(f.Stages, steps) {
		return name
	}
	return ""
}

func (d design) checkFull(flows []flow) error {
	if len(flows) != 2 {
		return errors.New("expected two baseline workflows")
	}
	for i, f := range flows {
		shift := "通用交接"
		if i == 0 && d.majorPump {
			shift = "两班交接"
		}
		if f.Index != i+1 || d.class(f) != []string{"排水泵组", "矿用运输车"}[i] ||
			f.Load != []string{"较多附件", "少量附件"}[i] || f.Shifts != shift || len(f.Notes) != 0 ||
			len(f.Scenario) != 64 || len(f.Review) != 64 {
			return fmt.Errorf("unexpected %s baseline flow %d", d.name, i+1)
		}
	}
	return nil
}
