package engine

import (
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// MongoIssuedToken describes a HoneyToken minted during a MongoDB wire-protocol
// decoy session and reported back to Store on close. It aliases
// DataDecoyIssuedToken so adapters can pass either type seamlessly.
type MongoIssuedToken = DataDecoyIssuedToken

// MongoProbe carries sanitized MongoDB wire-protocol (OP_MSG / OP_QUERY) decoy
// session telemetry. Plaintext credentials and SASL proofs are strictly never
// accepted or stored; only AuthPayloadLen and sanitized metadata are recorded.
type MongoProbe struct {
	RemoteIP        string
	WireOp          string
	ClientApp       string
	DriverName      string
	AuthMechanism   string
	Username        string
	AuthAttempted   bool
	AuthPayloadLen  int
	WriteAttempted  bool
	Commands        []string
	CommandCount    int
	Databases       []string
	Collections     []string
	TokenIssued     string
	IssuedTokens    []MongoIssuedToken
	TokenRedeemed   bool
	TokenFormat     string
	TokenEpochLag   int
	RedeemedClaims  scene.TokenClaims
	RedeemedChannel string
	RedeemedWorker  string
	ForgedToken     bool
	BytesRead       int
	BytesWritten    int
	StallMS         int64
}

func hasMongoFindCommand(cmds []string) bool {
	for _, cmd := range cmds {
		switch strings.ToLower(strings.TrimSpace(cmd)) {
		case "find", "aggregate", "getmore", "listcollections", "listdatabases":
			return true
		}
	}
	return false
}

func hasMongoAuthCommand(cmds []string) bool {
	for _, cmd := range cmds {
		switch strings.ToLower(strings.TrimSpace(cmd)) {
		case "saslstart", "saslcontinue", "authenticate":
			return true
		}
	}
	return false
}

// RecordMongoProbe attributes a MongoDB wire-protocol decoy session to a
// campaign (RedeemedClaims > source IP > byWorker > new), records
// cross-protocol HoneyToken redemption & multi_worker_correlation (immediately
// promoting to L4/contain), registers MongoDB-minted HoneyTokens
// (ChannelMongo=38), updates CampaignMeter & TotalMongoProbes, and fans out
// telemetry sinks and SSE verdicts strictly outside all locks.
func (s *Store) RecordMongoProbe(probe MongoProbe) (Outcome, error) {
	ip := normalizeProbeIP(probe.RemoteIP)
	wireOp := Sanitize(strings.ToUpper(strings.TrimSpace(probe.WireOp)), 32)
	clientApp := Sanitize(probe.ClientApp, 128)
	driverName := Sanitize(probe.DriverName, 128)
	authMech := Sanitize(strings.ToUpper(strings.TrimSpace(probe.AuthMechanism)), 32)
	username := Sanitize(probe.Username, 64)
	authPayloadLen := max(0, probe.AuthPayloadLen)
	redeemedCh := Sanitize(probe.RedeemedChannel, 32)
	redeemedWorker := Sanitize(probe.RedeemedWorker, 64)

	cmds := sanitizeList(probe.Commands, 32, 64)
	dbs := sanitizeList(probe.Databases, 16, 64)
	colls := sanitizeList(probe.Collections, 16, 96)
	cmdCount := max(probe.CommandCount, len(cmds))

	// Per-session Worker isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	// Fallback priority: Username > ClientApp > DriverName > "unknown".
	clientTag := username
	if clientTag == "" {
		clientTag = clientApp
	}
	if clientTag == "" {
		clientTag = driverName
	}
	if clientTag == "" {
		clientTag = "unknown"
	}
	ua := Sanitize("mongo-client/"+clientTag, MaxFieldBytes)

	claims := probe.RedeemedClaims
	hasToken := probe.TokenRedeemed && isValidHexCampaignID(claims.CampaignID)
	authAttempted := probe.AuthAttempted || authPayloadLen > 0 || authMech != "" || hasToken || probe.ForgedToken || hasMongoAuthCommand(cmds)

	isWrite := probe.WriteAttempted
	isFind := hasMongoFindCommand(cmds)

	// Path priority: /mongodb/write > /mongodb/find > /mongodb/auth > /mongodb.
	path := "/mongodb"
	switch {
	case isWrite:
		path = "/mongodb/write"
	case isFind:
		path = "/mongodb/find"
	case authAttempted:
		path = "/mongodb/auth"
	}

	primaryColl := ""
	if len(colls) > 0 {
		if len(dbs) > 0 {
			primaryColl = Sanitize(dbs[0]+"."+colls[0], 128)
		} else {
			primaryColl = colls[0]
		}
	}

	resourceID := ""
	switch {
	case primaryColl != "":
		resourceID = primaryColl
	case hasToken && claims.TokenID != "":
		resourceID = Sanitize(claims.TokenID, 64)
	case len(dbs) > 0:
		resourceID = dbs[0]
	case username != "":
		resourceID = username
	case clientApp != "":
		resourceID = clientApp
	case driverName != "":
		resourceID = driverName
	case len(cmds) > 0:
		resourceID = cmds[0]
	}

	// Merge explicit IssuedTokens and primary TokenIssued (supporting either
	// a formatted TokenID "ht-..." or a raw signed HoneyToken).
	issued := make([]DataDecoyIssuedToken, 0, len(probe.IssuedTokens)+1)
	seenTID := make(map[string]bool, len(probe.IssuedTokens)+1)
	for i := 0; i < len(probe.IssuedTokens) && len(issued) < maxDataDecoyIssuedItems; i++ {
		it := probe.IssuedTokens[i]
		tid := Sanitize(it.TokenID, 64)
		if tid == "" || seenTID[tid] {
			continue
		}
		seenTID[tid] = true
		it.TokenID = tid
		if it.Channel == 0 {
			it.Channel = scene.ChannelMongo
		}
		issued = append(issued, it)
	}
	if rawIssued := strings.TrimSpace(probe.TokenIssued); rawIssued != "" && len(issued) < maxDataDecoyIssuedItems {
		tid := ""
		ch := scene.ChannelMongo
		depth := 0
		if hasToken {
			depth = int(claims.Depth)
		}
		if cl, _, _, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), rawIssued); ok {
			tid = cl.TokenID
			if cl.Channel != 0 {
				ch = cl.Channel
			}
			depth = int(cl.Depth)
		} else {
			tid = Sanitize(rawIssued, 64)
		}
		if tid != "" && !seenTID[tid] {
			slot := "mongo:session"
			if len(colls) > 0 {
				slot = Sanitize("mongo:"+colls[0], 64)
			} else if isFind {
				slot = "mongo:find"
			}
			issued = append(issued, DataDecoyIssuedToken{
				TokenID: tid,
				Slot:    slot,
				Channel: ch,
				Depth:   depth,
			})
		}
	}

	var sb strings.Builder
	writeField := func(format string, args ...any) {
		if sb.Len() > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, format, args...)
	}
	if wireOp != "" {
		writeField("op=%s", wireOp)
	}
	if clientApp != "" {
		writeField("app=%s", clientApp)
	}
	if driverName != "" {
		writeField("driver=%s", driverName)
	}
	if authMech != "" {
		writeField("mech=%s", authMech)
	}
	if username != "" {
		writeField("user=%s", username)
	}
	if authPayloadLen > 0 {
		writeField("auth_len=%d", authPayloadLen)
	}
	if authAttempted {
		switch {
		case hasToken:
			writeField("auth=token_valid")
		case probe.ForgedToken:
			writeField("auth=forged")
		default:
			writeField("auth=attempted")
		}
	}
	if hasToken && redeemedCh == "" && claims.Channel != 0 {
		redeemedCh = scene.ChannelName(claims.Channel)
	}
	if redeemedCh != "" {
		writeField("redeemed_ch=%s", redeemedCh)
	}
	if redeemedWorker != "" {
		writeField("redeemed_worker=%s", redeemedWorker)
	}
	if cmdCount > 0 {
		if len(cmds) > 0 {
			writeField("cmds=%d[%s]", cmdCount, strings.Join(cmds[:min(len(cmds), 8)], ","))
		} else {
			writeField("cmds=%d", cmdCount)
		}
	}
	if len(dbs) > 0 {
		writeField("dbs=%s", strings.Join(dbs[:min(len(dbs), 4)], ","))
	}
	if len(colls) > 0 {
		writeField("colls=%s", strings.Join(colls[:min(len(colls), 4)], ","))
	}
	if isWrite {
		writeField("write=true")
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [mongo_probe] %s (client=%s, cmds=%d)", path, clientTag, cmdCount)
	switch {
	case isWrite:
		dedupDetail = primaryColl
		if dedupDetail == "" && len(dbs) > 0 {
			dedupDetail = dbs[0]
		}
		if dedupDetail == "" {
			dedupDetail = "write"
		}
		extraAction = "mongo_write_attempt"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [mongo_probe] %s (MongoDB写入尝试 %s, client=%s, cmds=%d)", path, dedupDetail, clientTag, cmdCount)
	case isFind:
		dedupDetail = primaryColl
		if dedupDetail == "" && len(dbs) > 0 {
			dedupDetail = dbs[0]
		}
		if dedupDetail == "" && len(cmds) > 0 {
			dedupDetail = cmds[0]
		}
		if dedupDetail == "" {
			dedupDetail = "find"
		}
		extraAction = "mongo_collection_query"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [mongo_probe] %s (敏感集合枚举 %s, client=%s, cmds=%d)", path, dedupDetail, clientTag, cmdCount)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "mongo_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [mongo_probe] %s (伪造凭据, client=%s)", path, clientTag)
	case authAttempted:
		dedupDetail = username
		if dedupDetail == "" {
			dedupDetail = authMech
		}
		if dedupDetail == "" {
			dedupDetail = "auth"
		}
		extraAction = "mongo_auth_attempt"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [mongo_probe] %s (SASL认证尝试 %s, client=%s)", path, dedupDetail, clientTag)
	default:
		dedupDetail = clientTag
		extraAction = "mongo_handshake"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [mongo_probe] %s (MongoDB线缆握手探测 client=%s, cmds=%d)", path, clientTag, cmdCount)
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "MONGODB",
		path:          path,
		routeKind:     "mongo_decoy",
		probeCategory: "mongo_probe",
		protoLabel:    "MongoDB",
		ownChannel:    scene.ChannelMongo,
		resourceID:    resourceID,
		sample:        sample,
		dedupDetail:   dedupDetail,
		extraAction:   extraAction,
		extraObject:   extraObject,
		probeSummary:  summary,
		hasToken:      hasToken,
		forgedToken:   probe.ForgedToken,
		tokenEpochLag: max(0, probe.TokenEpochLag),
		tokenClaims:   claims,
		issuedTokens:  issued,
		eventBytes:    eventBytes,
		stallMS:       max(int64(0), probe.StallMS),
		protoKind:     protoMongo,
	})
}
