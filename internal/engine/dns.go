package engine

import (
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// DNSProbe carries sanitized RFC 1035 UDP DNS out-of-band canary decoy telemetry
// captured by internal/dnsdecoy.
type DNSProbe struct {
	IP            string
	QName         string
	RawQName      string
	QType         string
	QClass        uint16
	RCode         string
	IsCanary      bool
	TokenValid    bool
	TokenFormat   string
	TokenEpochLag int
	TokenClaims   scene.TokenClaims
	ForgedToken   bool
	ExfilLabel    string
	AnswerSummary string
	IssuedTokens  []DataDecoyIssuedToken
	BytesRead     int
	BytesWritten  int
	StallMS       int64
}

// RecordDNSProbe attributes a UDP DNS out-of-band canary query to a campaign
// (TokenClaims > source IP > byWorker > new), records cross-protocol HoneyToken
// redemption & multi_worker_correlation (immediately promoting to L4/contain),
// registers DNS-minted HoneyTokens (ChannelDNS=18), updates CampaignMeter &
// TotalDNSProbes, and fans out telemetry sinks and SSE verdicts outside locks.
func (s *Store) RecordDNSProbe(probe DNSProbe) (Outcome, error) {
	ip := Sanitize(probe.IP, 64)
	qname := Sanitize(probe.QName, 253)
	if qname == "" {
		qname = Sanitize(probe.RawQName, 253)
	}
	qtype := Sanitize(strings.ToUpper(strings.TrimSpace(probe.QType)), 16)
	if qtype == "" {
		qtype = "A"
	}
	rcode := Sanitize(strings.ToUpper(strings.TrimSpace(probe.RCode)), 16)
	if rcode == "" {
		rcode = "NOERROR"
	}
	exfilLabel := Sanitize(probe.ExfilLabel, 64)
	ansSummary := Sanitize(probe.AnswerSummary, 160)

	// Per-campaign exfil label isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	ua := "dns-client"
	if exfilLabel != "" {
		ua = Sanitize("dns-client/"+exfilLabel, MaxFieldBytes)
	}

	hasToken := probe.TokenValid && isValidHexCampaignID(probe.TokenClaims.CampaignID)
	isCanary := probe.IsCanary || hasToken || probe.ForgedToken || exfilLabel != ""

	path := "/dns/query"
	if isCanary {
		path = "/dns/canary"
	}

	resourceID := ""
	switch {
	case hasToken && probe.TokenClaims.TokenID != "":
		resourceID = Sanitize(probe.TokenClaims.TokenID, 64)
	case exfilLabel != "":
		resourceID = exfilLabel
	case qname != "":
		resourceID = Sanitize(qname, 128)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "qtype=%s qname=%s rcode=%s canary=%t", qtype, qname, rcode, isCanary)
	if exfilLabel != "" {
		fmt.Fprintf(&sb, " exfil=%s", exfilLabel)
	}
	switch {
	case hasToken:
		sb.WriteString(" token=valid")
	case probe.ForgedToken:
		sb.WriteString(" token=forged")
	}
	if ansSummary != "" {
		fmt.Fprintf(&sb, " ans=%s", ansSummary)
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := qtype + ":" + qname
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [dns_probe] %s (%s %s, %s)", path, qtype, qname, rcode)
	switch {
	case hasToken:
		dedupDetail = probe.TokenClaims.TokenID
		if dedupDetail == "" {
			dedupDetail = qtype + ":" + exfilLabel
		}
		extraAction = "dns_oob_canary"
		extraObject = qname
		if extraObject == "" {
			extraObject = dedupDetail
		}
		summary = fmt.Sprintf("捕获异常探测 [dns_probe] %s (%s %s, OOB金丝雀命中)", path, qtype, qname)
	case probe.ForgedToken:
		dedupDetail = "forged:" + qtype
		extraAction = "dns_canary_forged"
		extraObject = qname
		if extraObject == "" {
			extraObject = path
		}
		summary = fmt.Sprintf("捕获异常探测 [dns_probe] %s (%s %s, 伪造凭据)", path, qtype, qname)
	case isCanary:
		if exfilLabel != "" {
			dedupDetail = exfilLabel
		}
		extraAction = "dns_oob_canary"
		extraObject = qname
		if extraObject == "" {
			extraObject = path
		}
		summary = fmt.Sprintf("捕获异常探测 [dns_probe] %s (%s %s, canary=%s)", path, qtype, qname, exfilLabel)
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "DNS",
		path:          path,
		routeKind:     "dns_decoy",
		probeCategory: "dns_probe",
		protoLabel:    "DNS",
		ownChannel:    scene.ChannelDNS,
		resourceID:    resourceID,
		sample:        sample,
		dedupDetail:   dedupDetail,
		extraAction:   extraAction,
		extraObject:   extraObject,
		probeSummary:  summary,
		hasToken:      hasToken,
		forgedToken:   probe.ForgedToken,
		tokenEpochLag: max(0, probe.TokenEpochLag),
		tokenClaims:   probe.TokenClaims,
		issuedTokens:  probe.IssuedTokens,
		eventBytes:    eventBytes,
		stallMS:       max(int64(0), probe.StallMS),
		protoKind:     protoDNS,
	})
}
