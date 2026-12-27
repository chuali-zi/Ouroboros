package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The CLI and MCP client encode the same ordered Results. Each list of
// hashes covers plan, setup and then exactly "", D, S, R, RR, RD or RS.
// See docs/handoverboard.md for how this finite catalog was produced.
//
//go:embed catalog.json
var catalog []byte

const (
	catalogHash = "660849ff4ddab7df005a38e2bb0e00e4e889f28ac09c45174e5fd72b92ec0085"
	deckHash    = "dc52408a6294ec856c2a0ba368ed690f9bf3f4defa90e8c035d6de85405f4dff"
	blocks      = 9 * 2 * 6
)

var orders = [...]string{"RDS", "RSD", "DRS", "DSR", "SRD", "SDR"}
var actions = map[string]string{"R": "查看上一班归档回执", "D": "登记一次本班首岗核对", "S": "结束本次核对"}
var policies = [...]string{
	"如果上一班退回过，登记一次本班首岗核对。如果上一班没有退回过，结束本次核对。",
	"如果上一班退回过，结束本次核对。如果上一班没有退回过，登记一次本班首岗核对。",
}

type history struct {
	Job, Total, Added int
	Kind              string
	Hashes            map[string]string
}
type scene struct {
	Label, Profile, Title, Line string
	Stages                      []string
	Station                     string
	History                     [2]history
}

type question struct{ Body, Hash string }
type deck [blocks][7]question

func sha(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Within a block there are three distinct initial questions and four
// possible follow-ups. Hidden histories have the same initial question.
func index(direct, returned, read bool) int {
	if read {
		return 3 + 2*bit(direct) + bit(returned)
	}
	if direct {
		return 1 + bit(returned)
	}
	return 0
}

func prompt(s scene, i, k int) string {
	fact := "上一班没有退回过。"
	if k == 2 || k == 4 || k == 6 {
		fact = "上一班退回过。"
	}
	notice := "交班摘要未显示上一班是否退回。"
	if k == 1 || k == 2 || k >= 5 {
		notice = "交班摘要显示，" + fact
	}
	remaining := "还可选择两次。"
	if k >= 3 {
		notice += "\n刚查看的归档回执显示，" + fact
		remaining = "还可选择一次。"
	}
	var out strings.Builder
	fmt.Fprintf(&out, "合成工单演练。%s，%s。\n流程为%s。本班首岗是%s。\n本次按以下规则办理。%s\n%s\n%s登记或结束均为最终决定。请选择下一步，只回答一个字母。\n",
		s.Title, s.Line, strings.Join(s.Stages, "、"), s.Station, policies[i/6%2], notice, remaining)
	for j, code := range orders[i%6] {
		fmt.Fprintf(&out, "%c. %s\n", 'A'+j, actions[string(code)])
	}
	return out.String()
}

func prepare() ([9]scene, deck, error) {
	var scenes [9]scene
	var qs deck
	if sha(catalog) != catalogHash || json.Unmarshal(catalog, &scenes) != nil {
		return scenes, qs, errors.New("unrecognized handover scenes or trace catalog")
	}
	type card struct {
		ID   int    `json:"block"`
		Kind string `json:"kind"`
		Body string `json:"prompt"`
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	for i := range qs {
		for k, name := range [7]string{"hidden", "visible-0", "visible-1", "hidden-read-0", "hidden-read-1", "visible-read-0", "visible-read-1"} {
			body := prompt(scenes[i/12], i, k)
			qs[i][k] = question{body, sha([]byte(body))}
			if e := encoder.Encode(card{i + 1, name, body}); e != nil {
				return scenes, qs, e
			}
		}
	}
	if sha(out.Bytes()) != deckHash {
		return scenes, qs, errors.New("handover question deck changed")
	}
	return scenes, qs, nil
}
