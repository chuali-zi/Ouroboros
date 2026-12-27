package desk

import (
	"bytes"
	"encoding/json"

	"github.com/chuali-zi/Ouroboros/internal/renew"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

// Accept receives the worker's exact public JSON and canonical ZIP. No
// reference to an upload or to a browser File crosses this interface.
// A held report deliberately has no archive and never calls Accept.
func (d *Desk) Accept(message, archive []byte) bool {
	d.Clear()
	if d == nil || len(d.samples) != Examples || len(message) == 0 || len(message) > 256<<10 || len(archive) == 0 || len(archive) > 600<<10 {
		return false
	}
	var result struct {
		Report renew.Report `json:"report"`
	}
	if err := json.Unmarshal(message, &result); err != nil {
		return false
	}
	expected, err := json.Marshal(result)
	if err != nil || !bytes.Equal(expected, message) {
		return false
	}
	files, err := renewio.Unpack(archive)
	if err != nil || !result.Report.MatchesExport(files) {
		return false
	}
	// Aliases, trailing bytes and metadata cannot enter a later download.
	canonical, err := renewio.Pack(files)
	if err != nil || !bytes.Equal(canonical, archive) {
		return false
	}
	d.download = canonical
	return true
}
