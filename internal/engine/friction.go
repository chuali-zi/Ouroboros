package engine

const (
	FrictionBaseline      uint8 = 0
	FrictionBreadcrumb    uint8 = 1
	FrictionExpansion     uint8 = 2
	FrictionCognitiveTrap uint8 = 3
)

// FrictionProfile describes the deterministic adaptive cognitive-friction tier
// computed from per-campaign engagement signals.
type FrictionProfile struct {
	Level             uint8  `json:"level"`
	Label             string `json:"label"`
	ContextMultiplier int    `json:"context_multiplier"`
	TargetBreadcrumbs int    `json:"target_breadcrumbs"`
}

// ComputeFriction maps campaign engagement depth, cross-worker correlations,
// probe volume, token redemptions, and rollover cycles to a bounded adaptive
// cognitive-friction profile (Levels 0..3).
func ComputeFriction(depth, correlations, probes, tokensRedeemed, cycles int) FrictionProfile {
	switch {
	case correlations > 0 || cycles > 0 || depth >= 4:
		return FrictionProfile{
			Level:             FrictionCognitiveTrap,
			Label:             "cognitive_trap",
			ContextMultiplier: 4,
			TargetBreadcrumbs: 6,
		}
	case depth >= 2 || tokensRedeemed >= 2:
		return FrictionProfile{
			Level:             FrictionExpansion,
			Label:             "expansion",
			ContextMultiplier: 3,
			TargetBreadcrumbs: 4,
		}
	case depth >= 1 || tokensRedeemed >= 1 || probes >= 2:
		return FrictionProfile{
			Level:             FrictionBreadcrumb,
			Label:             "breadcrumb",
			ContextMultiplier: 2,
			TargetBreadcrumbs: 2,
		}
	default:
		return FrictionProfile{
			Level:             FrictionBaseline,
			Label:             "baseline",
			ContextMultiplier: 1,
			TargetBreadcrumbs: 1,
		}
	}
}
