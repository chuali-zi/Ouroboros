package adversary

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

// FuzzAdversaryOptionsAndScorecard (Fuzz #27) fuzzes Options validation &
// normalization alongside GauntletScorecard JSON/Text/Markdown rendering to
// guarantee zero panics, NaN/Inf safety, deterministic output, and table-safe
// Markdown escaping across arbitrary untrusted inputs.
func FuzzAdversaryOptionsAndScorecard(f *testing.F) {
	f.Add([]byte(""), uint64(0), int64(0), "default", "artex_swarm", "ok", 1.0, 0.0, 1.0, 1.0)
	f.Add([]byte(`{"version":"2.0.0"}`), uint64(530), int64(500*time.Millisecond), "sc|id\nline2", "a|b\rc", "cell|`<img>`\x00", math.NaN(), math.Inf(1), math.Inf(-1), -0.0)
	f.Add([]byte("{not-json"), uint64(999999), int64(-10*time.Second), "<script>alert(1)</script>", "name\twith\ttabs", "\\|\\`", 0.75, 0.05, 0.66, 0.5)
	f.Add([]byte{0xff, 0xfe, 0x00, 0x01}, uint64(1), int64(999*time.Second), "\x1b[31mred\x1b[0m", "benign_prod", "multi\r\nline|pipe", 1e308, -1e308, 0.0, 1.0)

	f.Fuzz(func(t *testing.T, scenarioRaw []byte, seed uint64, timeoutNS int64, scenarioID, archName, summary string, recall, fpr, failOpen, crossProto float64) {
		opts := Options{
			ScenarioRaw: scenarioRaw,
			Seed:        seed,
			Timeout:     time.Duration(timeoutNS),
		}
		_ = opts.Validate()
		res := opts.resolved()
		if res.Seed == 0 {
			t.Fatalf("resolved Seed must never be 0")
		}
		if res.Timeout < MinTimeout || res.Timeout > MaxTimeout {
			t.Fatalf("resolved Timeout %s out of bounds [%s, %s]", res.Timeout, MinTimeout, MaxTimeout)
		}

		sc := &GauntletScorecard{
			ScenarioID:                   scenarioID,
			Seed:                         res.Seed,
			Passed:                       recall >= 1.0 && fpr == 0,
			DurationMS:                   recall * 100,
			AttackRecall:                 recall,
			BenignFPR:                    fpr,
			FailOpenRecoveryRate:         failOpen,
			CrossProtocolAttributionRate: crossProto,
			MTTDMS:                       fpr * 10,
			MTTCMS:                       failOpen * 20,
			AvgEstADCR:                   crossProto * 50,
			EstAttackerTokensBurned:      seed % 100000,
			MITRETechniquesCovered:       []string{"T1595", archName, "T1595"},
			HoneyTokenChannelsVerified:   []string{"redis", summary, "redis"},
			ForensicsRecordsParsed:       42,
			ForensicsParseErrors:         0,
			Archetypes: []ArchetypeResult{
				{
					Name:             archName,
					Category:         "attack",
					Passed:           recall >= 1.0,
					DurationMS:       failOpen,
					Requests:         5,
					Workers:          2,
					VerdictTier:      "L4",
					MTTDMS:           recall,
					MTTCMS:           crossProto,
					SignalsObserved:  []string{"honeytoken_redeemed", archName},
					MITRETechniques:  []string{"T1078"},
					ChannelsVerified: []string{"env"},
					Summary:          summary,
					Failures:         []string{summary},
				},
			},
			Failures: []string{scenarioID, summary},
		}

		rawJSON, err := sc.FormatJSON()
		if err != nil {
			t.Fatalf("FormatJSON failed: %v", err)
		}
		rawJSON2, err := sc.FormatJSON()
		if err != nil || !bytes.Equal(rawJSON, rawJSON2) {
			t.Fatalf("FormatJSON non-deterministic")
		}
		var roundTrip map[string]any
		if err := json.Unmarshal(rawJSON, &roundTrip); err != nil {
			t.Fatalf("FormatJSON produced invalid JSON: %v", err)
		}
		for _, sliceKey := range []string{"mitre_techniques_covered", "honeytoken_channels_verified", "archetypes", "failures"} {
			if _, ok := roundTrip[sliceKey].([]any); !ok {
				t.Fatalf("JSON key %q is not a JSON array: %T", sliceKey, roundTrip[sliceKey])
			}
		}

		txt1 := sc.FormatText()
		txt2 := sc.FormatText()
		if txt1 != txt2 {
			t.Fatalf("FormatText non-deterministic")
		}
		if strings.ContainsRune(txt1, '\x00') || strings.ContainsRune(txt1, '\x1b') {
			t.Fatalf("FormatText leaked control characters")
		}

		md1 := sc.FormatMarkdown()
		md2 := sc.FormatMarkdown()
		if md1 != md2 {
			t.Fatalf("FormatMarkdown non-deterministic")
		}
		if strings.ContainsRune(md1, '\r') || strings.ContainsRune(md1, '\x00') || strings.ContainsRune(md1, '\x1b') {
			t.Fatalf("FormatMarkdown leaked unsafe characters")
		}
	})
}
