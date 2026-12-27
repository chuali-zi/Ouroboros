package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Both sides of the adapter boundary are pinned. Never pass an operator's
// local replacement of an example on to the experimental CLI.
type fixture struct {
	label, file, source string
	scope               int
	profile             string
}

const (
	branches = "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29"
	loads    = "737e3ce140ed8bee001907b4de93f4f4725b666d9cad449bbe5c97eae67685a0"
)

var fixtures = []fixture{
	{"井下排水", "mine-drainage.csv", "daa00d6f27f44a0d904a092e45027824a970bbd84a269f7860faf3a8ae39cb23", 0, "1b9737ead92a4f6c638d554b63c3f167de5a3ab00599d9ca5aad1f9e196966e5"},
	{"露天运输", "mine-haulage.csv", "66d8da985d30739882588803f5cae9d554753d2cd418ba06c832437776510efc", 0, "c3310366b4701cb9a43046c53a1af0761ba2cc37190f1344811ebc859833efbe"},
	{"仓储拣配", "warehouse.csv", "b40126c4e8d19b15dd7186738f0ba88a718a53961e2991fc3b469ca25e6b06da", 0, "5289551aa78fed0d17c159cc51a5cbf5077554b7e1c73058ca773ccf5dae1c29"},
	{"制造工序", "factory.csv", "9d25e9ff6357b7aaedc5a44fbf7630d0abf084c1b5e37a2756dffa33c62a9453", 0, "b1a59bd27be13b6c0fab94d0843a27ebaedbf4eb3c0cdd434b8dba90e73e5151"},
	{"设备后勤", "equipment.json", "99fb756bbbea886007f87b72d9de1f1a577d75e83c2a17cd2dd38b85ec7197c8", 0, "6c4801ae4699cadfed1003a2c3e699c6728d267928375ee9b3b3897b937ee774"},
	{"仅矿区表头", "mine-fields.json", "5854b47dfa2832b4d1cfee968b915e81ac5a02440736923daa0f2b209643dcac", 0, "a490128fe19ba3d932a8c3ad1dbd52c998b2532969cce3acf4a6ea46d58983a6"},
	{"同矿排水", "mine-branches.csv", branches, 1, "33cb69bcc1e70b812381a7eafb96c52f95ad1ebd6b6da6ce47fd29a9b22b5abc"},
	{"同矿运输", "mine-branches.csv", branches, 2, "eef14882eec2b327b00c4928512c46d4bc896ad3d807fb10787d03db2a442052"},
	{"同序泵组", "mine-loads.csv", loads, 1, "6221e3af5d24b9204a4b3c4c374322ff980da77423422d7a1b4ae6a7104a7cdf"},
	{"同序矿卡", "mine-loads.csv", loads, 2, "93cd2da58ece8e41d98c2534e6b2009b3322ce06c408eecf4c69622259b47517"},
}

type stage struct {
	Title    string `json:"title"`
	Station  string `json:"station"`
	Check    string `json:"check"`
	Evidence string `json:"evidence"`
}

type plan struct {
	Profile string   `json:"profile"`
	Title   string   `json:"title"`
	Lines   []string `json:"lines"`
	Stages  []stage  `json:"stages"`
	Max     int      `json:"max_pending"`
	Per     int      `json:"per_check"`
}

type scenario struct {
	plan
	label, path string
	seed        uint64
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func load(ctx context.Context, adapter, dir string, x fixture) (scenario, error) {
	var s scenario
	data, e := os.ReadFile(filepath.Join("..", "examples", "adapt", x.file))
	if e != nil || digest(data) != x.source {
		return s, errors.New("run in lab with the original synthetic examples")
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, adapter, "-input", "-", "-scope", fmt.Sprint(x.scope), "-out", "-")
	cmd.Stdin = bytes.NewReader(data)
	raw, e := cmd.Output()
	if e != nil || digest(raw) != x.profile {
		return s, errors.New("unexpected adapter output")
	}
	var p struct {
		Seed      uint64
		Title     string
		Lines     []string
		Inventory struct {
			Max int `json:"max_pending"`
			Per int `json:"per_check"`
		}
		Trail  struct{ Stations []string }
		Stages []struct {
			Title  string
			Checks []string
		}
	}
	if json.Unmarshal(raw, &p) != nil || len(p.Stages) < 3 || len(p.Stages) > 5 || len(p.Stages) != len(p.Trail.Stations) ||
		len(p.Lines) < 2 || len(p.Lines) > 4 || p.Inventory.Max < 2 || p.Inventory.Max > 12 || p.Inventory.Max%2 != 0 || p.Inventory.Per < 1 {
		return s, errors.New("invalid scenario")
	}
	s.label, s.seed, s.path = x.label, p.Seed, filepath.Join(dir, x.profile[:16]+".json")
	s.plan = plan{Profile: x.profile[:16], Title: p.Title, Lines: p.Lines, Max: p.Inventory.Max, Per: p.Inventory.Per}
	for i, v := range p.Stages {
		if len(v.Checks) != 2 {
			return s, errors.New("missing check or evidence")
		}
		s.Stages = append(s.Stages, stage{v.Title, p.Trail.Stations[i], v.Checks[0], v.Checks[1]})
	}
	return s, os.WriteFile(s.path, raw, 0600)
}
