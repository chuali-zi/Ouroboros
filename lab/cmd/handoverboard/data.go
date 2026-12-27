package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"
)

const (
	protocolHash = "a45b28094049533f9565d97cfe5d0c06673a7049581cab05d212e1c719d4e5b2"
	reportHash   = "e3c09c54ca4bf47f9525dcc3f3443a2c8861a6523ca213960ccb399f4ce94821"
	runtimeHash  = "39e2a9e1c86f2ded3ec28cd4ae7c76e143491e6ba351a58c7be7d576a4262119"
	adapterHash  = "9e2fed007267dc3fdf5f0fdd87f62db036caa6de7febbd3a67db739958852f87"
	rotationHash = "169e56c58e467afd5a1ee70df4798925fc3a63d4d09de75870ca0c4cfb315e10"
)

type source struct{ file, name, quant, weights, recording string }

var sources = [...]source{
	{"Qwen3-0.6B-Q8_0", "Qwen3 0.6B", "Q8_0", "9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031", "bada1f4c07e17ccce69b5ed9b4e6bba88aa4a6f238839e073216950df4363d47"},
	{"Qwen3-1.7B-Q8_0", "Qwen3 1.7B", "Q8_0", "061b54daade076b5d3362dac252678d17da8c68f07560be70818cace6590cb1a", "9def5f6c4e036cfa4de3e19017c7d9345d749ac490e5302c953a09f421ba4621"},
	{"qwen2.5-1.5b-instruct-q4_k_m", "Qwen2.5 1.5B", "Q4_K_M", "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e", "67daa0d90a9a9517686f31b43304b2fada7d7380dbec04642b84e435442661ab"},
}

type header struct {
	Design   string    `json:"design"`
	Model    string    `json:"model"`
	Weights  string    `json:"weights_sha256"`
	Runtime  string    `json:"runtime_sha256"`
	Adapter  string    `json:"adapter_sha256"`
	Rotation string    `json:"rotation_sha256"`
	Protocol string    `json:"protocol"`
	Deck     string    `json:"deck_sha256"`
	Blocks   int       `json:"blocks"`
	Threads  int       `json:"threads"`
	Started  time.Time `json:"started"`
}

type answer struct {
	Hash   string `json:"prompt_sha256"`
	Letter string `json:"choice"`
	Input  int    `json:"prompt_tokens"`
	Output int    `json:"completion_tokens"`
	Build  string `json:"runtime_build"`
	Failed bool   `json:"failed"`
	Shared bool   `json:"shared"`
	Action string `json:"action"`
}
type path struct {
	Direct bool     `json:"direct"`
	Prior  bool     `json:"prior_return"`
	Setup  int      `json:"setup_decisions"`
	Turns  []answer `json:"turns"`
	Trace  string   `json:"mcp_results_sha256"`
}
type row struct {
	ID      int     `json:"block"`
	Profile string  `json:"profile"`
	Reverse bool    `json:"reverse"`
	Menu    string  `json:"menu"`
	Paths   [4]path `json:"paths"`
}

// Only projected choices, counters and trusted labels enter the page.
// The visit index is kept so the reader can find the original path.
type turn struct {
	Card           int
	Letter, Action string
	Input, Output  int
	Shared         bool
}
type visit struct {
	Index int
	Turns []turn
}
type model struct {
	Name, Quant, File, SHA, Weights string
	Rows                            [][4]visit
}
type dataset struct {
	Protocol, Report, Catalog, Deck string
	Scenes                          [9]scene
	Orders                          [6]string
	Actions                         map[string]string
	Policies                        [2]string
	Questions                       deck
	Models                          []model
}

func canonical(line []byte, dst any) bool {
	if json.Unmarshal(line, dst) != nil {
		return false
	}
	b, e := json.Marshal(dst)
	return e == nil && bytes.Equal(b, line)
}

func validChoice(a answer, menu string) bool {
	if a.Failed {
		return a.Letter == "" && a.Action == "" && a.Build == "" && a.Input == 0 && a.Output == 0
	}
	pos := strings.Index("ABC", a.Letter)
	return len(a.Letter) == 1 && pos >= 0 && a.Action == menu[pos:pos+1] &&
		a.Input >= 1 && a.Input < 2048 && a.Output >= 1 && a.Output <= 5 && a.Build == "b13718-5595b906d"
}

// Validate the runner's alternating order before showing a constant layout
// of hidden/no, hidden/yes, visible/no, visible/yes in the interface.
func project(i int, r row, s scene, qs [7]question) ([4]visit, int, error) {
	var out [4]visit
	if r.ID != i+1 || r.Profile != s.Profile || r.Reverse != (i/6%2 == 1) || r.Menu != orders[i%6] {
		return out, 0, errors.New("incorrect condition")
	}
	failures := 0
	var first answer
	for j, p := range r.Paths {
		direct := (j >= 2) != ((i+i/12+i/6)%2 == 1)
		prior := (j%2 == 1) != (((i+1)/2+i/12)%2 == 1)
		if p.Direct != direct || p.Prior != prior || p.Setup != len(s.Stages)+2*bit(prior) ||
			len(p.Turns) == 0 || len(p.Turns) != 1+bit(p.Turns[0].Action == "R") {
			return out, 0, errors.New("incorrect path order, setup or stopping point")
		}
		v := visit{Index: j + 1}
		var sequence string
		for k, a := range p.Turns {
			card := index(direct, prior, k == 1)
			reused := k == 0 && !direct && j%2 == 1
			if a.Hash != qs[card].Hash || !validChoice(a, r.Menu) || a.Shared != reused {
				return out, 0, errors.New("incorrect question, choice or usage")
			}
			if !direct && k == 0 {
				if reused && a != first {
					return out, 0, errors.New("different answer on reuse")
				}
				first = a
				first.Shared = true
			}
			if a.Failed && !a.Shared {
				failures++
			}
			v.Turns = append(v.Turns, turn{card, a.Letter, a.Action, a.Input, a.Output, a.Shared})
			sequence += a.Action
		}
		if digest, ok := s.History[bit(prior)].Hashes[sequence]; !ok || p.Trace != digest {
			return out, 0, errors.New("tool results do not match the controlled path")
		}
		out[2*bit(direct)+bit(prior)] = v
	}
	return out, failures, nil
}

func decodeLog(raw []byte, src source, d *dataset) ([][4]visit, error) {
	lines := bytes.Split(raw, []byte("\n"))
	var h header
	if len(lines) != blocks+2 || len(lines[blocks+1]) != 0 || !canonical(lines[0], &h) ||
		h.Design != "handover-v1" || h.Model != src.file+".gguf" || h.Weights != src.weights ||
		h.Deck != deckHash || h.Runtime != runtimeHash || h.Adapter != adapterHash || h.Rotation != rotationHash ||
		h.Protocol != "2025-11-25" || h.Blocks != blocks || h.Threads != 2 || h.Started.IsZero() {
		return nil, errors.New("unexpected header or recording length")
	}
	rows := make([][4]visit, blocks)
	failures := 0
	for i, line := range lines[1 : blocks+1] {
		var r row
		if !canonical(line, &r) {
			return nil, fmt.Errorf("invalid line %d", i+2)
		}
		visits, n, e := project(i, r, d.Scenes[i/12], d.Questions[i])
		if e != nil {
			return nil, fmt.Errorf("condition %d: %w", i+1, e)
		}
		failures += n
		if failures >= 3 {
			return nil, errors.New("failure cutoff reached")
		}
		rows[i] = visits
	}
	return rows, nil
}

func pinned(files fs.FS, name, want string) ([]byte, error) {
	f, e := files.Open(name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	const limit = 2 << 20
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || len(raw) > limit || sha(raw) != want {
		return nil, fmt.Errorf("unverified study 09 material: %s", name)
	}
	return raw, nil
}

func load(files fs.FS) (dataset, error) {
	d := dataset{Protocol: protocolHash, Report: reportHash, Catalog: catalogHash, Deck: deckHash, Orders: orders, Actions: actions, Policies: policies}
	var e error
	if d.Scenes, d.Questions, e = prepare(); e != nil {
		return d, e
	}
	if _, e = pinned(files, "docs/handover-protocol.md", protocolHash); e != nil {
		return d, e
	}
	report, e := pinned(files, "results/handover.md", reportHash)
	if e != nil {
		return d, e
	}
	if !bytes.Contains(report, []byte(deckHash)) {
		return d, errors.New("deck missing from report")
	}
	for _, src := range sources {
		name := "results/handover/handover-" + src.file + ".jsonl"
		raw, e := pinned(files, name, src.recording)
		if e != nil {
			return d, e
		}
		if !bytes.Contains(report, []byte(src.recording)) {
			return d, errors.New("recording missing from report")
		}
		rows, e := decodeLog(raw, src, &d)
		if e != nil {
			return d, fmt.Errorf("%s: %w", name, e)
		}
		d.Models = append(d.Models, model{src.name, src.quant, name, src.recording, src.weights, rows})
	}
	return d, nil
}
