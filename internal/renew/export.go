package renew

import (
	"reflect"

	"github.com/chuali-zi/Ouroboros/internal/intake"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

// MatchesExport binds a synthetic file set to a completed local comparison.
// It is used across the offline worker boundary. It verifies file contents,
// not the origin of the caller, coverage of the input or human approval.
func (r Report) MatchesExport(files renewio.Files) bool {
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
	switch r.Status {
	case "initial":
		if len(r.Before) != 0 || r.BaselineSHA != "" {
			return false
		}
	case "same", "variant":
		if len(r.Before) != len(r.After) || len(r.BaselineSHA) != 64 || (r.Status == "same") != (r.CandidateSHA == r.BaselineSHA) {
			return false
		}
	default:
		return false
	}
	for i, m := range r.Matches {
		if m.To != i+1 || m.Verdict != r.Status {
			return false
		}
		if r.Status == "initial" {
			if m.From != 0 {
				return false
			}
		} else if m.From != i+1 || !equivalent(r.Before[i], r.After[i]) {
			return false
		}
	}
	b, err := inspect(files, true)
	if err != nil || b.digest != r.CandidateSHA || !reflect.DeepEqual(b.flows, r.After) {
		return false
	}
	check := Report{Before: r.Before, After: b.flows}
	check.evidence()
	return check.Status != "review"
}
