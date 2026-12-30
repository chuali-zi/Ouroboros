package engine

import (
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// SMTPProbe carries sanitized ESMTP/SMTP decoy session telemetry captured by
// internal/smtpdecoy.
type SMTPProbe struct {
	IP            string
	HeloHost      string
	AuthMechanism string
	AuthUser      string
	AuthAttempted bool
	TokenValid    bool
	TokenFormat   string
	TokenEpochLag int
	TokenClaims   scene.TokenClaims
	ForgedToken   bool
	Commands      []string
	CommandCount  int
	MailFrom      string
	RcptTo        []string
	VrfyQueries   []string
	DataReceived  bool
	DataBytes     int
	MessageID     string
	IssuedTokens  []DataDecoyIssuedToken
	BytesRead     int
	BytesWritten  int
	StallMS       int64
}

// RecordSMTPProbe attributes an ESMTP/SMTP decoy session to a campaign
// (TokenClaims > source IP > byWorker > new), records cross-protocol HoneyToken
// redemption & multi_worker_correlation (immediately promoting to L4/contain),
// registers SMTP-minted HoneyTokens (ChannelSMTP=22), updates CampaignMeter &
// TotalSMTPProbes, and fans out telemetry sinks and SSE verdicts outside locks.
func (s *Store) RecordSMTPProbe(probe SMTPProbe) (Outcome, error) {
	ip := Sanitize(probe.IP, 64)
	heloHost := Sanitize(probe.HeloHost, 128)
	authMech := Sanitize(strings.ToUpper(strings.TrimSpace(probe.AuthMechanism)), 32)
	authUser := Sanitize(probe.AuthUser, 128)
	mailFrom := Sanitize(probe.MailFrom, 128)
	messageID := Sanitize(probe.MessageID, 64)

	// Per-session EHLO/HELO host isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	ua := "smtp-client"
	if heloHost != "" {
		ua = Sanitize("smtp-client/"+heloHost, MaxFieldBytes)
	}

	cmds := sanitizeList(probe.Commands, 32, 32)
	rcptTo := sanitizeList(probe.RcptTo, 16, 128)
	vrfyQueries := sanitizeList(probe.VrfyQueries, 16, 128)

	dataReceived := probe.DataReceived || probe.DataBytes > 0
	dataBytes := max(0, probe.DataBytes)

	path := "/smtp"
	switch {
	case dataReceived:
		path = "/smtp/data"
	case len(vrfyQueries) > 0:
		path = "/smtp/vrfy"
	case probe.AuthAttempted:
		path = "/smtp/auth"
	}

	hasToken := probe.TokenValid && isValidHexCampaignID(probe.TokenClaims.CampaignID)

	resourceID := ""
	switch {
	case messageID != "":
		resourceID = messageID
	case hasToken && probe.TokenClaims.TokenID != "":
		resourceID = Sanitize(probe.TokenClaims.TokenID, 64)
	case len(vrfyQueries) > 0:
		resourceID = vrfyQueries[0]
	case len(rcptTo) > 0:
		resourceID = rcptTo[0]
	case heloHost != "":
		resourceID = heloHost
	}

	cmdCount := max(probe.CommandCount, len(cmds))

	var sb strings.Builder
	if heloHost != "" {
		fmt.Fprintf(&sb, "helo=%s", heloHost)
	} else {
		sb.WriteString("helo=unknown")
	}
	if authMech != "" {
		fmt.Fprintf(&sb, " mech=%s", authMech)
	}
	if authUser != "" {
		fmt.Fprintf(&sb, " user=%s", authUser)
	}
	if probe.AuthAttempted {
		switch {
		case hasToken:
			sb.WriteString(" auth=token_valid")
		case probe.ForgedToken:
			sb.WriteString(" auth=forged")
		default:
			sb.WriteString(" auth=attempted")
		}
	}
	fmt.Fprintf(&sb, " cmds=%d", cmdCount)
	if len(cmds) > 0 {
		fmt.Fprintf(&sb, "[%s]", strings.Join(cmds[:min(len(cmds), 8)], ","))
	}
	if mailFrom != "" {
		fmt.Fprintf(&sb, " from=%s", mailFrom)
	}
	if len(rcptTo) > 0 {
		fmt.Fprintf(&sb, " rcpt=%s", strings.Join(rcptTo[:min(len(rcptTo), 4)], ","))
	}
	if len(vrfyQueries) > 0 {
		fmt.Fprintf(&sb, " vrfy=%s", strings.Join(vrfyQueries[:min(len(vrfyQueries), 4)], ","))
	}
	if dataReceived {
		fmt.Fprintf(&sb, " data=%d", dataBytes)
	}
	if messageID != "" {
		fmt.Fprintf(&sb, " msgid=%s", messageID)
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [smtp_probe] %s (helo=%s, cmds=%d)", path, heloHost, cmdCount)
	switch {
	case dataReceived:
		dedupDetail = messageID
		if dedupDetail == "" {
			dedupDetail = mailFrom
		}
		if dedupDetail == "" {
			dedupDetail = "data"
		}
		extraAction = "smtp_mail_data"
		extraObject = messageID
		if extraObject == "" && len(rcptTo) > 0 {
			extraObject = rcptTo[0]
		}
		if extraObject == "" {
			extraObject = path
		}
		summary = fmt.Sprintf("捕获异常探测 [smtp_probe] %s (邮件黑洞接收 %d B, cmds=%d)", path, dataBytes, cmdCount)
	case len(vrfyQueries) > 0:
		dedupDetail = vrfyQueries[0]
		extraAction = "smtp_vrfy_enum"
		extraObject = vrfyQueries[0]
		summary = fmt.Sprintf("捕获异常探测 [smtp_probe] %s (账户枚举 %s, cmds=%d)", path, vrfyQueries[0], cmdCount)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "smtp_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [smtp_probe] %s (伪造凭据, user=%s)", path, authUser)
	case len(cmds) > 0:
		dedupDetail = cmds[0]
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "SMTP",
		path:          path,
		routeKind:     "smtp_decoy",
		probeCategory: "smtp_probe",
		protoLabel:    "SMTP",
		ownChannel:    scene.ChannelSMTP,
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
		protoKind:     protoSMTP,
	})
}
