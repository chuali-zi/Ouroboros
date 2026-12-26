// Package measure stores and checks cumulative snapshots from the local
// consistency probe. Every row is cumulative and must never be summed.
package measure

import "time"

type Report struct {
	Signals         uint64    `json:"signals,omitempty"`
	SignalLost      uint64    `json:"signal_overwritten,omitempty"`
	Phase           string    `json:"phase"`
	At              time.Time `json:"at"`
	Started         time.Time `json:"started"`
	Product         string    `json:"product"`
	SHA             string    `json:"sha256"`
	Pairs           int       `json:"pairs"`
	Steps           uint64    `json:"steps"`
	Loops           uint64    `json:"loops"`
	Checks          uint64    `json:"checks"`
	Docs            uint64    `json:"documents"`
	Reviews         uint64    `json:"reviews"`
	Issued          uint64    `json:"issued"`
	Resolved        uint64    `json:"resolved"`
	Halted          uint64    `json:"halted"`
	Longest         uint64    `json:"longest"`
	Bytes           uint64    `json:"successful_bytes"`
	DistinctOrigins int       `json:"distinct_origins"`
	Swept           bool      `json:"swept"`
	Replays         uint64    `json:"replays"`
	Expected404     uint64    `json:"expected_404"`
	Expired         uint64    `json:"expired"`
	Occupied        int       `json:"occupied"`
	Ring            int       `json:"ring"`
	Rotated         uint64    `json:"rotated"`
	RSS             int64     `json:"rss_kib"`
	PeakRSS         int64     `json:"max_sampled_rss_kib"`
	Median          int64     `json:"p50_lt_us"`
	P95             int64     `json:"p95_lt_us"`
	P99             int64     `json:"p99_lt_us"`
	Max             int64     `json:"max_us"`
	Error           string    `json:"error,omitempty"`
}
