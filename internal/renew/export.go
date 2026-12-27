package renew

import (
	"reflect"

	"github.com/chuali-zi/Ouroboros/internal/intake"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

// MatchesExport binds a synthetic file set to a completed local comparison.
// It is used across the offline worker boundary. It verifies file contents,
// not the origin of the caller, coverage of the input or human approval.
func (r Report) MatchesExport(files, previous renewio.Files, variant int) bool {
	if r.Schema != "ouroboros-renew-v1" || !r.Exportable || len(r.Reasons) != 0 || len(r.After) == 0 || len(r.Matches) != len(r.After) {
		return false
	}
	switch r.Source {
	case "events":
		if r.Quality == nil || *r.Quality != (intake.Quality{}) || r.Minimization != nil && !r.Minimization.LocalKeys ||
			r.Sensitivity != nil && *r.Sensitivity != (Sensitivity{State: "stable"}) {
			return false
		}
	case "adapter":
		if r.Quality != nil || r.Minimization != nil || r.Sensitivity != nil {
			return false
		}
	default:
		return false
	}
	if variant < 0 || variant > 9999 {
		return false
	}
	var old batch
	var err error
	if previous != nil {
		old, err = inspect(previous, true)
		if err != nil {
			return false
		}
	}
	if variant == 0 {
		variant = max(1, old.variant)
	}
	b, err := inspect(files, true)
	if err != nil || b.variant != variant || b.digest != r.CandidateSHA || !reflect.DeepEqual(b.flows, r.After) ||
		old.digest != r.BaselineSHA || !reflect.DeepEqual(append([]Flow{}, old.flows...), r.Before) {
		return false
	}
	// Both sets of files have passed independent regeneration. A supported
	// comparison can only change the variant and the two file digests. Every
	// visible business property, index and change notice must still agree.
	status := "initial"
	if previous != nil {
		status = "same"
		if old.variant != variant {
			status = "variant"
		}
		if (status == "same") != (b.digest == old.digest) || len(b.flows) != len(old.flows) {
			return false
		}
		for i, f := range b.flows {
			a := old.flows[i]
			f.Variant, f.ScenarioSHA, f.ReviewSHA = a.Variant, a.ScenarioSHA, a.ReviewSHA
			if !reflect.DeepEqual(f, a) {
				return false
			}
		}
	}
	check := Report{Status: status, Before: old.flows, After: b.flows}
	check.evidence()
	// On an approved variant change the normalized bytes have to be
	// identical to the old batch. Re-derive the expected match notices.
	check.compare(old, old)
	return check.Status == status && r.Status == status && reflect.DeepEqual(check.Matches, r.Matches)
}
