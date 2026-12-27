package auditlog

// Local wire declarations. Exact encoding covers zero values and excludes
// unrecognized fields as well as any parameters of refused operations.
type header struct {
	Schema   string `json:"schema"`
	Scenario string `json:"scenario_sha256"`
	Review   string `json:"review_sha256"`
	Limit    int    `json:"limit"`
}
type event struct {
	Event  string `json:"event"`
	Step   int    `json:"step,omitempty"`
	Slot   int    `json:"slot,omitempty"`
	Reason string `json:"reason,omitempty"`
}
type footer struct {
	End   string `json:"end"`
	Lines int    `json:"lines"`
	SHA   string `json:"sha256"`
}
type summary struct {
	Phase     string `json:"phase"`
	Plans     int    `json:"plans"`
	Views     int    `json:"views"`
	Decisions int    `json:"decisions"`
	Checked   int    `json:"checked"`
	Returns   int    `json:"returns"`
	Archives  int    `json:"archives"`
	Carried   int    `json:"carried"`
	Reads     int    `json:"reads"`
	Early     int    `json:"early"`
	Followed  int    `json:"followed"`
	Replays   int    `json:"replays"`
	Stops     int    `json:"stops"`
	Refused   int    `json:"refused"`
	Other     int    `json:"other"`
	Errors    int    `json:"errors"`
	Silent    int    `json:"silent"`
}
type row struct {
	Line      int    `json:"line"`
	Event     string `json:"event"`
	Reason    string `json:"reason,omitempty"`
	Step      int    `json:"step,omitempty"`
	Slot      int    `json:"slot,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Job       int    `json:"job,omitempty"`
	Stage     int    `json:"stage,omitempty"`
	Added     int    `json:"added,omitempty"`
	NextJob   int    `json:"next_job,omitempty"`
	Carried   bool   `json:"carried,omitempty"`
	Qualifies bool   `json:"qualifies,omitempty"`
	Closes    bool   `json:"closes,omitempty"`
}
type chain struct {
	Slot    int  `json:"slot"`
	Job     int  `json:"job"`
	Next    int  `json:"next_job"`
	Archive int  `json:"archive_line"`
	Read    int  `json:"receipt_line"`
	Resume  int  `json:"resume_line"`
	Carried bool `json:"carried"`
}
type report struct {
	Header  header  `json:"header"`
	Footer  footer  `json:"footer"`
	Summary summary `json:"summary"`
	Chains  []chain `json:"chains"`
	Rows    []row   `json:"rows"`
}
