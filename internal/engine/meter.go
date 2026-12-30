package engine

import (
	"math"
)

const meterTokenRingCap = 24

// CampaignMeter tracks defender resource spend against estimated adversarial
// LLM context/token expenditure and the resulting Attacker-to-Defender Cost Ratio (ADCR).
type CampaignMeter struct {
	DefenderExecUS         uint64  `json:"defender_exec_us"`
	OutboundBytes          uint64  `json:"outbound_bytes"`
	StallMS                uint64  `json:"stall_ms"`
	ClientAborts           uint64  `json:"client_aborts"`
	EstClientTokens        uint64  `json:"est_client_tokens"`
	EstADCR                float64 `json:"est_adcr"`
	FrictionLevel          uint8   `json:"friction_level,omitempty"`
	FrictionInflatedTokens uint64  `json:"friction_inflated_tokens,omitempty"`
}

// ComputeADCR computes the estimated Attacker-to-Defender Cost Ratio rounded
// to 2 decimal places, guaranteed finite and non-negative.
func ComputeADCR(m CampaignMeter) float64 {
	if m.EstClientTokens == 0 {
		return 0
	}
	attackerUSD := float64(m.EstClientTokens) * 0.25 * (0.30 / 1e6)
	execUS := m.DefenderExecUS
	if execUS < 1 {
		execUS = 1
	}
	defenderUSD := float64(execUS)*1.2e-11 + float64(m.OutboundBytes)*9.0e-11
	if defenderUSD <= 0 {
		return 0
	}
	ratio := attackerUSD / defenderUSD
	if math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 {
		return 0
	}
	return math.Round(ratio*100) / 100
}

// recordCompoundTokensLocked updates the zero-allocation [24]uint32 sliding
// token ring while holding c.serial and returns the estimated client tokens
// incurred by this turn (sliding history context + reasoning/tool overhead).
func (c *campaign) recordCompoundTokensLocked(outboundBytes int) uint64 {
	if outboundBytes < 0 {
		outboundBytes = 0
	}
	stepToks := uint32(max(16, (outboundBytes+3)/4))
	c.meterTokenRing[c.meterRingPos] = stepToks
	c.meterRingPos = (c.meterRingPos + 1) % meterTokenRingCap
	if c.meterRingLen < meterTokenRingCap {
		c.meterRingLen++
	}
	var ctxToks uint64
	for i := uint8(0); i < c.meterRingLen; i++ {
		ctxToks += uint64(c.meterTokenRing[i])
	}
	return ctxToks + 128
}

// RecordStall updates tarpit stall duration and client-abort telemetry using
// only Store.mu (never acquiring Campaign.serial).
func (s *Store) RecordStall(campaignID string, stallMS uint64, aborted bool) {
	if stallMS == 0 && !aborted {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.live[campaignID]; ok {
		c.summary.Meter.StallMS += stallMS
		if aborted {
			c.summary.Meter.ClientAborts++
		}
		c.summary.Meter.EstADCR = ComputeADCR(c.summary.Meter)
	}
	s.total.StallMS += stallMS
	if aborted {
		s.total.ClientAborts++
	}
}
