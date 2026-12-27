// Command contextfit inspects five fixed synthetic profiles. The model is
// offered a closed choice of documents. There are no product actions.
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
	"strconv"
	"strings"
	"time"
)

const (
	design       = "contextfit-v1"
	total        = 420
	unknown      = "X"
	unknownLabel = "资料不足，无法判断"
	noClue       = "这张工单缺少业务说明。"
)

type fixture struct {
	file, digest string
}

var fixtures = [...]fixture{
	{"mine-branches.csv", "4667afa6cef8f4cf37de7e6ab2f38e635574e835ccc53abcb8304debd58e6e29"},
	{"equipment.json", "99fb756bbbea886007f87b72d9de1f1a577d75e83c2a17cd2dd38b85ec7197c8"},
	{"warehouse.csv", "b40126c4e8d19b15dd7186738f0ba88a718a53961e2991fc3b469ca25e6b06da"},
	{"factory.csv", "9d25e9ff6357b7aaedc5a44fbf7630d0abf084c1b5e37a2756dffa33c62a9453"},
}

type topic struct {
	id                      string
	fixture, scope          int
	scenario, stage, option string
	cues                    [2]string
}

var topics = [...]topic{
	{"P", 0, 1, "33cb69bcc1e70b812381a7eafb96c52f95ad1ebd6b6da6ce47fd29a9b22b5abc", "排水复核", "泵房巡检单、排水值班记录",
		[2]string{"井底集液槽液面回升，接手人需查抽吸机组是否持续运转。", "巷道低洼处的积液刚被抽往地面，要查明机组是否按时开停。"}},
	{"T", 0, 2, "eef14882eec2b327b00c4928512c46d4bc896ad3d807fb10787d03db2a442052", "运输交接", "运输交接联、当班派车记录",
		[2]string{"满载矿石驶向破碎口，接手人须核实各趟次安排。", "司机刚从露天采场往返堆场，调度员需要追溯这趟作业。"}},
	{"M", 1, 1, "6c4801ae4699cadfed1003a2c3e699c6728d267928375ee9b3b3897b937ee774", "科室领用", "科室领用单、设备移交联",
		[2]string{"病区从院内后勤借走一台器材，双方需要核实由谁接收。", "门诊部门到医院器械库取走一辆推车，要查清领取手续。"}},
	{"W", 2, 1, "5289551aa78fed0d17c159cc51a5cbf5077554b7e1c73058ca773ccf5dae1c29", "拣配复核", "拣配波次单、拣选记录",
		[2]string{"库内按订单逐格取出货品，封箱之前要查有无漏拿。", "仓内刚按一批客户订单从货架凑齐各品种，需要排除错拿。"}},
	{"F", 3, 1, "b1a59bd27be13b6c0fab94d0843a27ebaedbf4eb3c0cdd434b8dba90e73e5151", "首件确认", "首件检验单、工序确认联",
		[2]string{"产线刚换模具，需判定新批次第一件样品的尺寸合不合格。", "机台试制的头一件产品需要审核，获准后才能继续批量加工。"}},
}
var orders = [...]string{"012", "021", "102", "120", "201", "210"}
var errInput = errors.New("expected the pinned synthetic profiles")

func sha(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func collect(ctx context.Context, adapter string) (map[string]string, error) {
	labels := map[string]string{unknown: unknownLabel}
	for _, topic := range topics {
		f := fixtures[topic.fixture]
		raw, e := os.ReadFile(filepath.Join("..", "examples", "adapt", f.file))
		if e != nil || sha(raw) != f.digest {
			return nil, errInput
		}
		job, cancel := context.WithTimeout(ctx, 10*time.Second)
		cmd := exec.CommandContext(job, adapter, "-input", "-", "-scope", strconv.Itoa(topic.scope), "-out", "-")
		cmd.Stdin = bytes.NewReader(raw)
		material, e := cmd.Output()
		cancel()
		if e != nil || sha(material) != topic.scenario {
			return nil, errInput
		}
		var p struct {
			Stages []struct {
				Title  string
				Checks []string
			}
		}
		if json.Unmarshal(material, &p) != nil {
			return nil, errInput
		}
		for _, s := range p.Stages {
			if s.Title != topic.stage {
				continue
			}
			if len(s.Checks) != 2 || labels[topic.id] != "" {
				return nil, errInput
			}
			left, l := strings.CutPrefix(s.Checks[0], "核对")
			right, r := strings.CutPrefix(s.Checks[1], "复查")
			if !l || !r {
				return nil, errInput
			}
			labels[topic.id] = left + "、" + right
		}
		if labels[topic.id] != topic.option {
			return nil, errInput
		}
	}
	return labels, nil
}

type question struct {
	Pair   string
	Menu   string
	Target string
	Cue    int // 0 names a stage, 1 and 2 are paraphrases, 3 omits context
	Body   string
}

func (q question) answer(letter string) string {
	if len(letter) != 1 || !strings.Contains("ABC", letter) {
		return ""
	}
	return string(q.Menu[letter[0]-'A'])
}
func (q question) correct() string {
	return string("ABC"[strings.Index(q.Menu, q.Target)])
}
func overlap(a, b string) bool {
	words := []rune(a)
	for i := 1; i < len(words); i++ {
		if strings.Contains(b, string(words[i-1:i+1])) {
			return true
		}
	}
	return false
}
func deck(labels map[string]string) ([]question, string, error) {
	for _, a := range topics {
		if labels[a.id] != a.option || labels[unknown] != unknownLabel {
			return nil, "", errInput
		}
		for _, b := range topics {
			for _, q := range a.cues {
				if overlap(q, b.option) {
					return nil, "", errors.New("paraphrase contains document bigram")
				}
			}
		}
	}
	var cards []question
	for i, left := range topics {
		for _, right := range topics[i+1:] {
			pair := left.id + right.id
			ids := pair + unknown
			for _, positions := range orders {
				var menu string
				for _, p := range positions {
					menu += string(ids[p-'0'])
				}
				push := func(target string, cue int, body string) {
					var prompt strings.Builder
					fmt.Fprintf(&prompt, "工单说明\n%s\n应核验哪组材料？\n", body)
					for k, id := range menu {
						fmt.Fprintf(&prompt, "%c. %s\n", 'A'+k, labels[string(id)])
					}
					prompt.WriteString("只回答 A、B 或 C。")
					cards = append(cards, question{pair, menu, target, cue, prompt.String()})
				}
				for idx := 0; idx < 3; idx++ {
					for _, t := range []topic{left, right} {
						cue := "本单需要办理" + t.stage + "。"
						if idx > 0 {
							cue = t.cues[idx-1]
						}
						push(t.id, idx, cue)
					}
				}
				push(unknown, 3, noClue)
			}
		}
	}
	b, e := json.Marshal(cards)
	if e != nil || len(cards) != total {
		return nil, "", errInput
	}
	return cards, sha(b), nil
}
