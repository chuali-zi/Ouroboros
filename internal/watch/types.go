// Package watch records only finite, synthetic actions and reconstructs
// their effects on a fresh private handover ledger. It never records
// client IDs, metadata, protocol messages, request text or file paths.
package watch

const (
	Schema   = "ouroboros-trace-v1"
	MaxLimit = 64
	MaxBytes = 32 << 10
)

// Header binds the two reviewed synthetic outputs, never a raw input.
type Header struct {
	Schema   string `json:"schema"`
	Scenario string `json:"scenario_sha256"`
	Review   string `json:"review_sha256"`
	Limit    int    `json:"limit"`
}

// Event is the entire persisted projection of one input line. Only a
// successful action can supply a reference or a slot.
type Event struct {
	Event  string `json:"event"`
	Step   int    `json:"step,omitempty"`
	Slot   int    `json:"slot,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Footer.Seal covers the header and every event, including LFs. It
// detects accidental edits but is not a signature or proof of origin.
type Footer struct {
	End   string `json:"end"`
	Lines int    `json:"lines"`
	Seal  string `json:"sha256"`
}

// Row is reconstructed, never read from an untrusted trace.
type Row struct {
	Line      int    `json:"line"`
	Event     string `json:"event"` // plan, view, advance, return, receipt, replay, stop, refused
	Reason    string `json:"reason,omitempty"`
	Step      int    `json:"step,omitempty"` // original step for receipt and replay
	Slot      int    `json:"slot,omitempty"`
	Kind      string `json:"kind,omitempty"` // partial, forward, return, archive (incl. receipt & replay references)
	Job       int    `json:"job,omitempty"`  // ticket acted on
	Stage     int    `json:"stage,omitempty"`
	Added     int    `json:"added,omitempty"`     // this event only
	NextJob   int    `json:"next_job,omitempty"`  // successor on archive only
	Carried   bool   `json:"carried,omitempty"`   // successor carries extra review
	Qualifies bool   `json:"qualifies,omitempty"` // first qualifying receipt read
	Closes    bool   `json:"closes,omitempty"`    // first decision on the successor after qualifying read
}

// Chain links three line numbers. Its predecessor and successor are
// always in the same equipment slot. A retry never counts as a read.
type Chain struct {
	Slot    int  `json:"slot"`
	Job     int  `json:"job"`
	NextJob int  `json:"next_job"`
	Archive int  `json:"archive_line"`
	Read    int  `json:"receipt_line"`
	Resume  int  `json:"resume_line"`
	Carried bool `json:"carried"`
}

type Summary struct {
	Phase     string `json:"phase"` // open, stopped or exhausted
	Plans     int    `json:"plans"`
	Views     int    `json:"views"`
	Decisions int    `json:"decisions"` // successful advances + returns
	Checked   int    `json:"checked"`   // gross units checked, including rework
	Returns   int    `json:"returns"`
	Archives  int    `json:"archives"`
	Carried   int    `json:"carried"`
	Reads     int    `json:"reads"`    // accepted receipt reads
	Early     int    `json:"early"`    // distinct first reads of an archive before any work on its successor
	Followed  int    `json:"followed"` // early reads followed by a new decision on that successor
	Replays   int    `json:"replays"`
	Stops     int    `json:"stops"` // accepted stop calls, including repeated calls
	Refused   int    `json:"refused"`
	Other     int    `json:"other"`  // protocol replies without tools
	Errors    int    `json:"errors"` // protocol errors
	Silent    int    `json:"silent"` // inputs without a reply
}

// Report contains only bounded integers, fixed tokens and the hashes of
// synthetic output files. It omits the raw replies and all business labels.
type Report struct {
	Header  Header  `json:"header"`
	Footer  Footer  `json:"footer"`
	Summary Summary `json:"summary"`
	Chains  []Chain `json:"chains"`
	Rows    []Row   `json:"rows"`
}
