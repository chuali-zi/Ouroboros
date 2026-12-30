package engine

import (
	"slices"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// Verdict summarizes an edge-enforceable active-defense risk assessment for an IP.
type Verdict struct {
	IP              string   `json:"ip"`
	Found           bool     `json:"found"`
	CampaignID      string   `json:"campaign_id,omitempty"`
	CampaignState   string   `json:"campaign_state,omitempty"`
	MaxSeverity     string   `json:"max_severity"`
	Depth           int      `json:"depth"`
	WorkerCount     int      `json:"worker_count"`
	Correlations    int      `json:"correlations"`
	CorrelatedIPs   []string `json:"correlated_ips,omitempty"`
	RecommendedTier string   `json:"recommended_tier"`
	Action          string   `json:"action"`
}

// TokenVerification reports cryptographic validity and campaign redemption state
// for a presented multi-format HoneyToken.
type TokenVerification struct {
	Valid         bool   `json:"valid"`
	Format        string `json:"format,omitempty"`
	CampaignID    string `json:"campaign_id,omitempty"`
	Channel       string `json:"channel,omitempty"`
	ChannelID     uint8  `json:"channel_id,omitempty"`
	Depth         int    `json:"depth,omitempty"`
	TokenID       string `json:"token_id,omitempty"`
	Redeemed      bool   `json:"redeemed"`
	RedeemedCount int    `json:"redeemed_count,omitempty"`
	CampaignState string `json:"campaign_state,omitempty"`
	EpochLag      int    `json:"epoch_lag,omitempty"`
}

func severityRank(sev string) int {
	switch sev {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	default:
		return 0
	}
}

func tierRank(tier string) int {
	switch tier {
	case "L1":
		return 1
	case "L2":
		return 2
	case "L3":
		return 3
	case "L4":
		return 4
	default:
		return 0
	}
}

func actionForTier(tier string) string {
	switch tier {
	case "L4":
		return "contain"
	case "L3":
		return "shadow_divert"
	case "L2":
		return "tarpit"
	default:
		return "observe"
	}
}

func uniqueSortedIPs(workers []WorkerSummary) []string {
	ips := make([]string, 0, len(workers))
	seen := make(map[string]bool, len(workers))
	for _, w := range workers {
		if w.IP != "" && !seen[w.IP] {
			seen[w.IP] = true
			ips = append(ips, w.IP)
		}
	}
	slices.Sort(ips)
	return ips
}

func campaignHasIP(sum CampaignSummary, ip string) bool {
	for _, w := range sum.Workers {
		if w.IP == ip {
			return true
		}
	}
	return false
}

// VerdictForIP evaluates the active or recent campaign verdict associated with an IP.
func (s *Store) VerdictForIP(ip string) Verdict {
	ip = Sanitize(ip, 64)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.now())
	return s.verdictForIPLocked(ip)
}

func (s *Store) verdictForIPLocked(ip string) Verdict {
	var matched CampaignSummary
	found := false

	// Prefer active campaigns; if multiple active campaigns share an IP, pick the highest depth/most recent.
	for _, c := range s.live {
		if !campaignHasIP(c.summary, ip) {
			continue
		}
		if !found ||
			c.summary.Correlations > matched.Correlations ||
			(c.summary.Correlations == matched.Correlations && c.summary.Depth > matched.Depth) ||
			(c.summary.Correlations == matched.Correlations && c.summary.Depth == matched.Depth && c.summary.Last.After(matched.Last)) {
			matched = cloneCampaignSummary(c.summary)
			found = true
		}
	}

	// Fallback to retired campaigns (newest first).
	if !found {
		for i := len(s.recent) - 1; i >= 0; i-- {
			if campaignHasIP(s.recent[i], ip) {
				matched = cloneCampaignSummary(s.recent[i])
				found = true
				break
			}
		}
	}

	if !found {
		return Verdict{
			IP:              ip,
			Found:           false,
			CampaignState:   "none",
			MaxSeverity:     "none",
			RecommendedTier: "L1",
			Action:          "observe",
		}
	}

	maxSev := "none"
	maxTier := "L1"
	promoteSev := func(sev string) {
		if severityRank(sev) > severityRank(maxSev) {
			maxSev = sev
		}
	}
	promoteTier := func(tier string) {
		if tierRank(tier) > tierRank(maxTier) {
			maxTier = tier
		}
	}

	// Inspect retained signals for this campaign.
	w := &s.marks
	n := min(w.seq, uint64(SignalLimit))
	for i := uint64(0); i < n; i++ {
		sig := w.ring[(w.seq-n+i)%SignalLimit]
		if sig.CampaignID == matched.ID {
			promoteSev(sig.Severity)
			promoteTier(RuleConfidenceTier(sig.Rule))
		}
	}

	// Also synthesize floor severity/tier from campaign counters in case signal ring rolled over.
	if matched.Correlations > 0 || matched.Depth >= s.w.DeepLoopDepth() || matched.Cycles > 0 {
		promoteSev(SeverityCritical)
		promoteTier("L4")
	} else if matched.Depth > 0 || matched.Mutations > 0 {
		promoteSev(SeverityHigh)
		promoteTier("L3")
	} else if matched.TokensRedeemed > 0 {
		promoteSev(SeverityMedium)
		promoteTier("L3")
	} else if matched.Probes > 0 {
		promoteSev(SeverityMedium)
		promoteTier("L2")
	} else if matched.TokensIssued > 0 || matched.Steps > 0 {
		promoteSev(SeverityLow)
		promoteTier("L1")
	}

	return Verdict{
		IP:              ip,
		Found:           true,
		CampaignID:      matched.ID,
		CampaignState:   matched.State,
		MaxSeverity:     maxSev,
		Depth:           matched.Depth,
		WorkerCount:     matched.WorkerCount,
		Correlations:    matched.Correlations,
		CorrelatedIPs:   uniqueSortedIPs(matched.Workers),
		RecommendedTier: maxTier,
		Action:          actionForTier(maxTier),
	}
}

// VerifyToken validates a presented HoneyToken in any supported format across
// the active EpochWindow (current + grace slots) and looks up its campaign
// state and redemption counts under Store.mu.
func (s *Store) VerifyToken(rawToken string) TokenVerification {
	claims, format, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), rawToken)
	if !ok {
		return TokenVerification{Valid: false}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.now())

	state := "none"
	redeemedCount := 0
	if c, live := s.live[claims.CampaignID]; live {
		state = c.summary.State
		for _, tok := range c.summary.Tokens {
			if tok.TokenID == claims.TokenID {
				redeemedCount = tok.RedeemedCount
				break
			}
		}
	} else {
		for i := len(s.recent) - 1; i >= 0; i-- {
			if s.recent[i].ID == claims.CampaignID {
				state = s.recent[i].State
				for _, tok := range s.recent[i].Tokens {
					if tok.TokenID == claims.TokenID {
						redeemedCount = tok.RedeemedCount
						break
					}
				}
				break
			}
		}
	}

	return TokenVerification{
		Valid:         true,
		Format:        format,
		CampaignID:    claims.CampaignID,
		Channel:       scene.ChannelName(claims.Channel),
		ChannelID:     claims.Channel,
		Depth:         int(claims.Depth),
		TokenID:       claims.TokenID,
		Redeemed:      redeemedCount > 0,
		RedeemedCount: redeemedCount,
		CampaignState: state,
		EpochLag:      lag,
	}
}
