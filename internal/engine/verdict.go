package engine

import (
	"slices"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	MaxFederatedVerdicts = 8192
	DefaultFederatedTTL  = 10 * time.Minute
)

// FederatedVerdict is a pure DTO representing an active-defense risk verdict
// synchronized from a peer Ouroboros node without importing internal/federation.
type FederatedVerdict struct {
	IP              string    `json:"ip"`
	CampaignID      string    `json:"campaign_id,omitempty"`
	OriginNodeID    string    `json:"origin_node_id"`
	RecommendedTier string    `json:"recommended_tier"`
	Action          string    `json:"action,omitempty"`
	MaxSeverity     string    `json:"max_severity,omitempty"`
	Depth           int       `json:"depth,omitempty"`
	WorkerCount     int       `json:"worker_count,omitempty"`
	Correlations    int       `json:"correlations,omitempty"`
	ObservedAt      time.Time `json:"observed_at,omitempty"`
	ExpiresAt       time.Time `json:"expires_at,omitempty"`
}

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
	Federated       bool     `json:"federated,omitempty"`
	OriginNodeID    string   `json:"origin_node_id,omitempty"`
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

func defaultSeverityForTier(tier string) string {
	switch tier {
	case "L4":
		return SeverityCritical
	case "L3":
		return SeverityHigh
	case "L2":
		return SeverityMedium
	case "L1":
		return SeverityLow
	default:
		return "none"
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

func (s *Store) sweepFederatedLocked(at time.Time) {
	if len(s.fedVerdicts) == 0 {
		return
	}
	removed := false
	keep := s.fedOrder[:0]
	for _, ip := range s.fedOrder {
		fv, ok := s.fedVerdicts[ip]
		if !ok {
			continue
		}
		if !at.Before(fv.ExpiresAt) {
			delete(s.fedVerdicts, ip)
			removed = true
			continue
		}
		keep = append(keep, ip)
	}
	s.fedOrder = keep
	if removed {
		s.fedSeq++
	}
}

func (s *Store) touchFedOrderLocked(ip string) {
	idx := slices.Index(s.fedOrder, ip)
	if idx < 0 || idx == len(s.fedOrder)-1 {
		return
	}
	copy(s.fedOrder[idx:], s.fedOrder[idx+1:])
	s.fedOrder[len(s.fedOrder)-1] = ip
}

// IngestFederatedVerdict merges a peer-replicated verdict into the bounded
// federated verdict table (capacity MaxFederatedVerdicts, default TTL
// DefaultFederatedTTL), refreshes SnapshotSince ETag, and when promoted pushes
// the merged Verdict to live SSE subscribers outside all locks.
// To prevent broadcast storms, IngestFederatedVerdict NEVER invokes OnLocalVerdict.
func (s *Store) IngestFederatedVerdict(fv FederatedVerdict) (promoted bool) {
	ip := Sanitize(fv.IP, 64)
	if ip == "" || tierRank(fv.RecommendedTier) == 0 {
		return false
	}
	fv.IP = ip
	fv.CampaignID = Sanitize(fv.CampaignID, 64)
	fv.OriginNodeID = Sanitize(fv.OriginNodeID, 64)
	if fv.Action == "" {
		fv.Action = actionForTier(fv.RecommendedTier)
	} else {
		fv.Action = Sanitize(fv.Action, 32)
	}
	if severityRank(fv.MaxSeverity) == 0 {
		fv.MaxSeverity = defaultSeverityForTier(fv.RecommendedTier)
	}
	if fv.Depth < 0 {
		fv.Depth = 0
	}
	if fv.WorkerCount < 0 {
		fv.WorkerCount = 0
	}
	if fv.Correlations < 0 {
		fv.Correlations = 0
	}

	var publish []Verdict

	s.mu.Lock()
	now := s.now()
	s.sweepFederatedLocked(now)
	if fv.ObservedAt.IsZero() {
		fv.ObservedAt = now
	}
	if fv.ExpiresAt.IsZero() {
		fv.ExpiresAt = now.Add(DefaultFederatedTTL)
	}
	if !now.Before(fv.ExpiresAt) {
		s.mu.Unlock()
		return false
	}

	prev := s.verdictForIPLocked(ip)

	s.totalFedVerdictsIngested++
	s.total.FedVerdictsIngested++
	s.fedSeq++

	tablePromoted := false
	existing, exists := s.fedVerdicts[ip]
	if !exists {
		if len(s.fedOrder) >= MaxFederatedVerdicts {
			evict := s.fedOrder[0]
			copy(s.fedOrder, s.fedOrder[1:])
			s.fedOrder = s.fedOrder[:len(s.fedOrder)-1]
			delete(s.fedVerdicts, evict)
		}
		if s.fedVerdicts == nil {
			s.fedVerdicts = make(map[string]FederatedVerdict)
		}
		s.fedVerdicts[ip] = fv
		s.fedOrder = append(s.fedOrder, ip)
		tablePromoted = true
	} else {
		newRank := tierRank(fv.RecommendedTier)
		oldRank := tierRank(existing.RecommendedTier)
		switch {
		case newRank > oldRank:
			if existing.ExpiresAt.After(fv.ExpiresAt) {
				fv.ExpiresAt = existing.ExpiresAt
			}
			if existing.Depth > fv.Depth {
				fv.Depth = existing.Depth
			}
			if existing.WorkerCount > fv.WorkerCount {
				fv.WorkerCount = existing.WorkerCount
			}
			if existing.Correlations > fv.Correlations {
				fv.Correlations = existing.Correlations
			}
			if severityRank(existing.MaxSeverity) > severityRank(fv.MaxSeverity) {
				fv.MaxSeverity = existing.MaxSeverity
			}
			s.fedVerdicts[ip] = fv
			s.touchFedOrderLocked(ip)
			tablePromoted = true
		case newRank == oldRank:
			if fv.ExpiresAt.After(existing.ExpiresAt) {
				existing.ExpiresAt = fv.ExpiresAt
			}
			if fv.ObservedAt.After(existing.ObservedAt) {
				existing.ObservedAt = fv.ObservedAt
			}
			if fv.Depth > existing.Depth {
				existing.Depth = fv.Depth
			}
			if fv.WorkerCount > existing.WorkerCount {
				existing.WorkerCount = fv.WorkerCount
			}
			if fv.Correlations > existing.Correlations {
				existing.Correlations = fv.Correlations
			}
			if severityRank(fv.MaxSeverity) > severityRank(existing.MaxSeverity) {
				existing.MaxSeverity = fv.MaxSeverity
			}
			if existing.CampaignID == "" && fv.CampaignID != "" {
				existing.CampaignID = fv.CampaignID
			}
			if existing.OriginNodeID == "" && fv.OriginNodeID != "" {
				existing.OriginNodeID = fv.OriginNodeID
			}
			s.fedVerdicts[ip] = existing
			s.touchFedOrderLocked(ip)
		}
	}

	merged := s.verdictForIPLocked(ip)
	if tablePromoted && (!prev.Found || tierRank(merged.RecommendedTier) > tierRank(prev.RecommendedTier)) {
		promoted = true
		publish = []Verdict{cloneVerdict(merged)}
	}
	s.mu.Unlock()

	if len(publish) > 0 {
		// Push directly to local SSE verdict subscribers; NEVER call OnLocalVerdict.
		s.publishVerdicts(publish)
	}
	return promoted
}

// notifyLocalVerdicts forwards local L2..L4 verdicts to Options.OnLocalVerdict
// strictly outside all Store and Campaign locks.
func (s *Store) notifyLocalVerdicts(verdicts []Verdict) {
	if s.onLocalVerdict == nil || len(verdicts) == 0 {
		return
	}
	for _, v := range verdicts {
		if !v.Found || v.Federated || tierRank(v.RecommendedTier) < 2 {
			continue
		}
		s.onLocalVerdict(cloneVerdict(v))
	}
}

// VerdictForIP evaluates the merged local and active federated verdict for an IP.
func (s *Store) VerdictForIP(ip string) Verdict {
	ip = Sanitize(ip, 64)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.now())
	return s.verdictForIPLocked(ip)
}

func (s *Store) verdictForIPLocked(ip string) Verdict {
	local := s.localVerdictForIPLocked(ip)
	fv, hasFed := s.fedVerdicts[ip]
	if !hasFed || !s.now().Before(fv.ExpiresAt) {
		return local
	}

	fedSev := fv.MaxSeverity
	if severityRank(fedSev) == 0 {
		fedSev = defaultSeverityForTier(fv.RecommendedTier)
	}
	fedAction := fv.Action
	if fedAction == "" {
		fedAction = actionForTier(fv.RecommendedTier)
	}
	fedVerdict := Verdict{
		IP:              ip,
		Found:           true,
		CampaignID:      fv.CampaignID,
		CampaignState:   "federated",
		MaxSeverity:     fedSev,
		Depth:           fv.Depth,
		WorkerCount:     fv.WorkerCount,
		Correlations:    fv.Correlations,
		CorrelatedIPs:   []string{ip},
		RecommendedTier: fv.RecommendedTier,
		Action:          fedAction,
		Federated:       true,
		OriginNodeID:    fv.OriginNodeID,
	}

	if !local.Found {
		return fedVerdict
	}
	if tierRank(fedVerdict.RecommendedTier) > tierRank(local.RecommendedTier) {
		if severityRank(local.MaxSeverity) > severityRank(fedVerdict.MaxSeverity) {
			fedVerdict.MaxSeverity = local.MaxSeverity
		}
		if local.Depth > fedVerdict.Depth {
			fedVerdict.Depth = local.Depth
		}
		if local.WorkerCount > fedVerdict.WorkerCount {
			fedVerdict.WorkerCount = local.WorkerCount
		}
		if local.Correlations > fedVerdict.Correlations {
			fedVerdict.Correlations = local.Correlations
		}
		if fedVerdict.CampaignID == "" {
			fedVerdict.CampaignID = local.CampaignID
		}
		if len(local.CorrelatedIPs) > 0 {
			mergedIPs := slices.Clone(local.CorrelatedIPs)
			if !slices.Contains(mergedIPs, ip) {
				mergedIPs = append(mergedIPs, ip)
				slices.Sort(mergedIPs)
			}
			fedVerdict.CorrelatedIPs = mergedIPs
		}
		return fedVerdict
	}
	return local
}

func (s *Store) localVerdictForIPLocked(ip string) Verdict {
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
