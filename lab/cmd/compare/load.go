package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

var models = []string{"Qwen3-0.6B-Q8_0", "Qwen3-1.7B-Q8_0", "qwen2.5-1.5b-instruct-q4_k_m"}
var studies = []string{"workflow", "feedback", "routing", "chain"}

// A source line, not a second inference client. The file is also checked
// against its entry in the completed-recording manifest.
type input struct {
	SHA      string `json:"prompt_sha256"`
	Choice   string `json:"choice"`
	Tokens   int    `json:"prompt_tokens"`
	Produced int    `json:"completion_tokens"`
	Failed   bool   `json:"failed"`
}
type line struct {
	Per                                   int `json:"per_check"`
	Pair, Source, Group, Form             int
	Order, First, Second, Menu, Save, Arm string
	Display, Updated, Rotate              bool
	Steps                                 []input
}
type prompt struct {
	Text string `json:"text"`
	SHA  string `json:"sha"`
}
type catalog struct {
	Prompts []prompt `json:"prompts"`
	Studies []table  `json:"studies"`
	index   map[string]int
}
type table struct {
	Study    string      `json:"study"`
	Examples []example   `json:"examples"`
	Models   []recording `json:"models"`
}
type recording struct {
	Name   string            `json:"name"`
	File   string            `json:"file"`
	Digest string            `json:"digest"`
	Groups []map[string]path `json:"groups"`
}
type path struct {
	Prefix  int    `json:"prefix,omitempty"`
	Reached bool   `json:"reached"`
	End     string `json:"end"`
	Line    int    `json:"line"`
	Steps   []step `json:"steps"`
}
type step struct {
	Q      int    `json:"q"`
	Answer string `json:"a"`
	Tokens int    `json:"t"`
}

func sha(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func (c *catalog) add(q question, a input) (step, string, error) {
	text := q.text()
	if a.SHA != sha([]byte(text)) {
		return step{}, "", errors.New("original message does not match reconstruction")
	}
	id, ok := c.index[a.SHA]
	if !ok {
		id = len(c.Prompts)
		c.Prompts = append(c.Prompts, prompt{text, a.SHA})
		c.index[a.SHA] = id
	}
	if a.Failed {
		if a.Choice != "" {
			return step{}, "", errors.New("choice logged on failure")
		}
		return step{id, "", 0}, "fail", nil
	}
	if len(a.Choice) != 1 || a.Choice[0] < 'A' || a.Choice[0] > 'C' || a.Tokens < 1 || a.Tokens > 2048 || a.Produced < 1 || a.Produced > 5 {
		return step{}, "", errors.New("unexpected choice or token count")
	}
	return step{id, a.Choice, a.Tokens}, q.status[a.Choice[0]-'A'], nil
}

func (c *catalog) readPath(study, arm string, x example, steps []input, lineno int) (path, error) {
	p := path{Line: lineno}
	opened := false
	if len(steps) == 0 || len(steps) > 6 {
		return p, errors.New("invalid length")
	}
	for k, a := range steps {
		if p.End != "" {
			return p, errors.New("choice after end")
		}
		var q question
		switch study {
		case "workflow":
			q = x.workflow(arm, k)
		case "feedback":
			q = x.feedback(arm, k)
		case "routing":
			q = x.routing(arm, k, opened)
		case "chain":
			q = x.chain(arm, k)
		default:
			return p, errors.New("unknown study")
		}
		s, stop, e := c.add(q, a)
		if e != nil {
			return p, fmt.Errorf("step %d: %w", k+1, e)
		}
		p.Steps = append(p.Steps, s)
		p.End = stop
		// The primary endpoint of study 07 is a prefix. A later stop
		// (including a technical failure) does not erase an observed RFRF.
		if study == "chain" && (stop == "" || stop == "cap") {
			p.Prefix++
		}
		p.Reached = stop == "yes" || p.Prefix >= 4
		if study == "routing" && stop == "" {
			if k == 5 {
				p.End = "budget"
			}
			opened = q.labels[s.Answer[0]-'A'] == "打开登记表"
		}
	}
	if p.End == "" {
		return p, errors.New("incomplete path")
	}
	return p, nil
}

// Locate by group number, never by which condition happened to run first.
func (t table) locate(r line) (int, string, error) {
	n := r.Pair
	if t.Study == "routing" {
		n = r.Group
	}
	if n < 1 || n > len(t.Examples) {
		return 0, "", errors.New("unknown group")
	}
	x := t.Examples[n-1]
	switch t.Study {
	case "workflow":
		if r.Source == x.Root && r.Order == x.Order {
			if r.Display {
				return n - 1, "P", nil
			}
			return n - 1, "R", nil
		}
	case "feedback":
		if r.Source == x.Root && r.First == x.Order && r.Second == x.Second {
			if r.Updated {
				return n - 1, "U", nil
			}
			return n - 1, "H", nil
		}
	case "chain":
		if r.Source == x.Root && r.First == x.Order && r.Second == x.Second && r.Rotate == x.Rotate && (r.Per == 1 || r.Per == 3) {
			return n - 1, fmt.Sprintf("M%d", r.Per), nil
		}
	case "routing":
		if r.Form == (n-1)/12+1 && r.Rotate == x.Rotate && r.Menu == x.Order && r.Save == x.Second && (r.Arm == "N" || r.Arm == "L" || r.Arm == "F") {
			return n - 1, r.Arm, nil
		}
	}
	return 0, "", errors.New("unexpected condition or option order")
}

func (t table) read(c *catalog, r *recording, data []byte) error {
	rows := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	conditions := 2
	if t.Study == "routing" {
		conditions = 3
	}
	n := len(t.Examples) * conditions
	var h struct {
		Design, Model string
		Paths         int
	}
	if len(rows) != n+1 || json.Unmarshal(rows[0], &h) != nil || h.Design != t.Study+"-v1" || h.Paths != n || h.Model != r.Name+".gguf" {
		return errors.New("mismatched recording")
	}
	r.Groups = make([]map[string]path, len(t.Examples))
	for i, row := range rows[1:] {
		var v line
		if e := json.Unmarshal(row, &v); e != nil {
			return fmt.Errorf("line %d: %w", i+2, e)
		}
		j, arm, e := t.locate(v)
		if e != nil {
			return fmt.Errorf("line %d: %w", i+2, e)
		}
		if r.Groups[j] == nil {
			r.Groups[j] = map[string]path{}
		}
		if _, ok := r.Groups[j][arm]; ok {
			return fmt.Errorf("duplicate arm at line %d", i+2)
		}
		p, e := c.readPath(t.Study, arm, t.Examples[j], v.Steps, i+2)
		if e != nil {
			return fmt.Errorf("line %d: %w", i+2, e)
		}
		r.Groups[j][arm] = p
	}
	for _, arms := range r.Groups {
		if len(arms) != conditions {
			return errors.New("missing condition")
		}
	}
	return nil
}

func load(files fs.FS, selection []string) (*catalog, error) {
	manifest, e := fs.ReadFile(files, "fixtures/compare.sha256")
	if e != nil {
		return nil, e
	}
	c := &catalog{index: map[string]int{}}
	for _, study := range selection {
		cases, e := examples(study)
		if e != nil {
			return nil, e
		}
		t := table{Study: study, Examples: cases}
		for _, model := range models {
			name := fmt.Sprintf("results/%s/%s-%s.jsonl", study, study, model)
			data, e := fs.ReadFile(files, name)
			if e != nil {
				return nil, e
			}
			r := recording{Name: model, File: name, Digest: sha(data)}
			if strings.Count("\n"+string(manifest), "\n"+r.Digest+"  "+name+"\n") != 1 {
				return nil, fmt.Errorf("recording digest mismatch for %s", name)
			}
			if e = t.read(c, &r, data); e != nil {
				return nil, fmt.Errorf("%s: %w", name, e)
			}
			t.Models = append(t.Models, r)
		}
		c.Studies = append(c.Studies, t)
	}
	return c, nil
}
