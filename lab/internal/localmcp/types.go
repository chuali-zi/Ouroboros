// Package localmcp speaks only the five handover tools exposed by a
// trusted local rotation executable. It uses one stdio session per client.
package localmcp

// Wire types are intentionally independent of the product module.
type Stage struct {
	Title    string `json:"title"`
	Station  string `json:"station"`
	Check    string `json:"check"`
	Evidence string `json:"evidence"`
}

type Plan struct {
	Profile    string   `json:"profile"`
	Title      string   `json:"title"`
	Lines      []string `json:"lines"`
	Stages     []Stage  `json:"stages"`
	MaxPending int      `json:"max_pending"`
	PerCheck   int      `json:"per_check"`
}

type Job struct {
	Slot    int  `json:"slot"`
	ID      int  `json:"id"`
	Source  int  `json:"source"`
	Stage   int  `json:"stage"`
	Total   int  `json:"total"`
	Checked int  `json:"checked"`
	Returns int  `json:"returns"`
	Carried bool `json:"carried"`
}

type Receipt struct {
	Step   int    `json:"step"`
	Action string `json:"action"`
	Kind   string `json:"kind"`
	Added  int    `json:"added"`
	Before Job    `json:"before"`
	After  Job    `json:"after"`
}

type View struct {
	Phase    string `json:"phase"`
	Step     int    `json:"step"`
	Limit    int    `json:"limit"`
	Archived int    `json:"archived"`
	Returns  int    `json:"returns"`
	Jobs     []Job  `json:"jobs"`
}

type Result struct {
	Status  string   `json:"status"`
	View    View     `json:"view"`
	Plan    *Plan    `json:"plan,omitempty"`
	Receipt *Receipt `json:"receipt,omitempty"`
}
