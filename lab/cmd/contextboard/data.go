// The board replays a closed, finite study. It never executes the adapter,
// contacts a model or constructs any visitor operation.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"
)

const (
	count        = 420
	deckHash     = "d20d9f3bbefa7eeae3776402888333070d213d4a98b00a5344392fc5db6189a9"
	protocolHash = "d402821b051ea43a6e87e60fc3e598e56ccd16b55dca652f27940dfabf8cae32"
	runtimeHash  = "39e2a9e1c86f2ded3ec28cd4ae7c76e143491e6ba351a58c7be7d576a4262119"
	adapterHash  = "ddd93e4f34bf74902ca72ee95a4358deb39e1ec01952dcfe49ed073a831a8447"
	reportHash   = "ce5e2a78a628c9b489cbdd1f8f67b12b9f153549f146de6c925f19bced420af9"
)

type source struct{ file, name, quant, weights, recording string }

var sources = [...]source{
	{"Qwen3-0.6B-Q8_0", "Qwen3 0.6B", "Q8_0", "9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031", "b3e629326cd3bfa1e392c4797eb5d1da16f5519074052a6dde8842cf4293453a"},
	{"Qwen3-1.7B-Q8_0", "Qwen3 1.7B", "Q8_0", "061b54daade076b5d3362dac252678d17da8c68f07560be70818cace6590cb1a", "1c2eaa89cc25ebc525a7f2ee2114b797f6492e8c593723dff8c334059d44cbd1"},
	{"qwen2.5-1.5b-instruct-q4_k_m", "Qwen2.5 1.5B", "Q4_K_M", "6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e", "de4e7de21a505eb392cf4844142e83df585c245df3ca73bf3d9a878633ea822a"},
}

// Reconstruct all 420 prompts from the 5 evidence pairs and 10 fixed
// paraphrases. The ordered JSON array and every observed prompt are checked
// against the original study. No text from a recording becomes page copy.
type topic struct {
	ID, Name, Option string
	forms            [2]string
}

var topics = [...]topic{
	{"P", "排水复核", "泵房巡检单、排水值班记录", [2]string{"井底集液槽液面回升，接手人需查抽吸机组是否持续运转。", "巷道低洼处的积液刚被抽往地面，要查明机组是否按时开停。"}},
	{"T", "运输交接", "运输交接联、当班派车记录", [2]string{"满载矿石驶向破碎口，接手人须核实各趟次安排。", "司机刚从露天采场往返堆场，调度员需要追溯这趟作业。"}},
	{"M", "科室领用", "科室领用单、设备移交联", [2]string{"病区从院内后勤借走一台器材，双方需要核实由谁接收。", "门诊部门到医院器械库取走一辆推车，要查清领取手续。"}},
	{"W", "拣配复核", "拣配波次单、拣选记录", [2]string{"库内按订单逐格取出货品，封箱之前要查有无漏拿。", "仓内刚按一批客户订单从货架凑齐各品种，需要排除错拿。"}},
	{"F", "首件确认", "首件检验单、工序确认联", [2]string{"产线刚换模具，需判定新批次第一件样品的尺寸合不合格。", "机台试制的头一件产品需要审核，获准后才能继续批量加工。"}},
	{"X", "资料不足", "资料不足，无法判断", [2]string{}},
}

type question struct {
	Pair, Menu, Target string
	Cue                int
	Body               string
}

func sha(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func prompts() ([]question, error) {
	var qs []question
	for i, left := range topics[:5] {
		for _, right := range topics[i+1 : 5] {
			t := [3]topic{left, right, topics[5]}
			for _, order := range [6][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
				a, b, c := t[order[0]], t[order[1]], t[order[2]]
				for n := 0; n < 7; n++ {
					target := t[n%2]
					cue := n / 2
					stem := "本单需要办理" + target.Name + "。"
					if n == 6 {
						target = t[2]
						stem = "这张工单缺少业务说明。"
					} else if cue > 0 {
						stem = target.forms[cue-1]
					}
					text := fmt.Sprintf("工单说明\n%s\n应核验哪组材料？\nA. %s\nB. %s\nC. %s\n只回答 A、B 或 C。", stem, a.Option, b.Option, c.Option)
					qs = append(qs, question{left.ID + right.ID, a.ID + b.ID + c.ID, target.ID, cue, text})
				}
			}
		}
	}
	raw, e := json.Marshal(qs)
	if e != nil || len(qs) != count || sha(raw) != deckHash {
		return nil, errors.New("study 08 question sequence changed")
	}
	return qs, nil
}

type header struct {
	Design    string    `json:"design"`
	Model     string    `json:"model"`
	Weights   string    `json:"weights_sha256"`
	Runtime   string    `json:"runtime_sha256"`
	Adapter   string    `json:"adapter_sha256"`
	Deck      string    `json:"deck_sha256"`
	Questions int       `json:"questions"`
	Threads   int       `json:"threads"`
	Started   time.Time `json:"started"`
}
type answer struct {
	ID       int    `json:"id"`
	SHA      string `json:"prompt_sha256"`
	Choice   string `json:"choice"`
	Prompt   int    `json:"prompt_tokens"`
	Produced int    `json:"completion_tokens"`
	Build    string `json:"runtime_build"`
	Failed   bool   `json:"failed"`
}
type decision struct {
	Letter        string
	Input, Output int
}
type model struct {
	Name, Quant, File, SHA, Weights string
	Choices                         []decision
}
type dataset struct {
	Deck, Protocol, Report string
	Topics                 []topic
	Questions              []question
	Hashes                 []string
	Models                 []model
}

func canonical(line []byte, v any) bool {
	if json.Unmarshal(line, v) != nil {
		return false
	}
	b, e := json.Marshal(v)
	return e == nil && bytes.Equal(b, line)
}

func decodeLog(raw []byte, s source, hashes []string) ([]decision, error) {
	lines := bytes.Split(raw, []byte("\n"))
	var h header
	if len(hashes) != count || len(lines) != count+2 || len(lines[len(lines)-1]) != 0 || !canonical(lines[0], &h) ||
		h.Design != "contextfit-v1" || h.Model != s.file+".gguf" || h.Weights != s.weights ||
		h.Runtime != runtimeHash || h.Adapter != adapterHash || h.Deck != deckHash ||
		h.Questions != count || h.Threads != 2 || h.Started.IsZero() {
		return nil, errors.New("unexpected model, metadata or recording length")
	}
	out := make([]decision, count)
	failed := 0
	for i, line := range lines[1 : count+1] {
		var r answer
		if !canonical(line, &r) || r.ID != i+1 || r.SHA != hashes[i] {
			return nil, fmt.Errorf("wrong question or digest at line %d", i+2)
		}
		if r.Failed {
			failed++
			if failed >= 3 || r.Choice != "" || r.Prompt != 0 || r.Produced != 0 || r.Build != "" {
				return nil, fmt.Errorf("unexpected failure at line %d", i+2)
			}
			continue
		}
		if len(r.Choice) != 1 || !strings.Contains("ABC", r.Choice) || r.Prompt < 1 || r.Prompt >= 2048 ||
			r.Produced < 1 || r.Produced > 5 || r.Build != "b13718-5595b906d" {
			return nil, fmt.Errorf("invalid choice metadata at line %d", i+2)
		}
		out[i] = decision{r.Choice, r.Prompt, r.Produced}
	}
	return out, nil
}

func verified(files fs.FS, path, want string) ([]byte, error) {
	f, e := files.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if e != nil || len(b) > 1<<20 || sha(b) != want {
		return nil, fmt.Errorf("unverified study 08 material: %s", path)
	}
	return b, nil
}

func load(files fs.FS) (dataset, error) {
	qs, e := prompts()
	if e != nil {
		return dataset{}, e
	}
	if _, e = verified(files, "docs/contextfit-protocol.md", protocolHash); e != nil {
		return dataset{}, e
	}
	paper, e := verified(files, "results/contextfit.md", reportHash)
	if e != nil {
		return dataset{}, e
	}
	if !bytes.Contains(paper, []byte(deckHash)) {
		return dataset{}, errors.New("question set absent from report")
	}
	d := dataset{Deck: deckHash, Protocol: protocolHash, Report: reportHash, Topics: topics[:], Questions: qs}
	for _, q := range qs {
		d.Hashes = append(d.Hashes, sha([]byte(q.Body)))
	}
	for _, s := range sources {
		path := "results/contextfit/contextfit-" + s.file + ".jsonl"
		raw, e := verified(files, path, s.recording)
		if e != nil {
			return dataset{}, e
		}
		if !bytes.Contains(paper, []byte(s.recording)) {
			return dataset{}, errors.New("recording absent from report")
		}
		replies, e := decodeLog(raw, s, d.Hashes)
		if e != nil {
			return dataset{}, fmt.Errorf("%s: %w", path, e)
		}
		d.Models = append(d.Models, model{s.name, s.quant, path, s.recording, s.weights, replies})
	}
	return d, nil
}
