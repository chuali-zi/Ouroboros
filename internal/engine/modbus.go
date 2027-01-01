package engine

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// ModbusIssuedToken describes a HoneyToken minted during a Modbus-TCP ICS/OT
// wire-protocol decoy session and reported back to Store on close. It aliases
// DataDecoyIssuedToken so adapters can pass either type seamlessly.
type ModbusIssuedToken = DataDecoyIssuedToken

// ModbusProbe carries sanitized Modbus-TCP ICS/OT wire-protocol decoy session
// telemetry. Raw attacker-written register/coil bytes and plaintext credentials
// are strictly never accepted or stored; only sanitized target descriptors,
// function codes, unit IDs, token attribution, and byte/timing counters are
// recorded.
type ModbusProbe struct {
	RemoteIP        string
	UnitIDs         []uint8
	FunctionCodes   []string
	CommandCount    int
	ReadTargets     []string
	WriteTargets    []string
	DeviceIDProbed  bool
	WriteAttempted  bool
	ExceptionCount  int
	TokenIssued     string
	IssuedTokens    []ModbusIssuedToken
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

// RecordModbusProbe attributes a Modbus-TCP ICS/OT wire-protocol decoy session
// to a campaign (RedeemedClaims > source IP > byWorker > new), records
// cross-protocol HoneyToken redemption & multi_worker_correlation (immediately
// promoting to L4/contain), registers Modbus-minted HoneyTokens
// (ChannelModbus=42), updates CampaignMeter & TotalModbusProbes, and fans out
// telemetry sinks and SSE verdicts strictly outside all locks.
func (s *Store) RecordModbusProbe(probe ModbusProbe) (Outcome, error) {
	ip := normalizeProbeIP(probe.RemoteIP)
	redeemedCh := Sanitize(probe.RedeemedChannel, 32)
	redeemedWorker := Sanitize(probe.RedeemedWorker, 64)

	unitIDs := make([]uint8, 0, min(len(probe.UnitIDs), 16))
	var seenUnit [256]bool
	for _, uid := range probe.UnitIDs {
		if len(unitIDs) >= 16 {
			break
		}
		if !seenUnit[uid] {
			seenUnit[uid] = true
			unitIDs = append(unitIDs, uid)
		}
	}

	fcs := sanitizeList(probe.FunctionCodes, 32, 32)
	reads := sanitizeList(probe.ReadTargets, 32, 64)
	writes := sanitizeList(probe.WriteTargets, 16, 64)
	cmdCount := max(probe.CommandCount, len(fcs))
	exCount := max(0, probe.ExceptionCount)

	// Per-session Worker fingerprint encodes the first observed Modbus Unit ID
	// ("modbus-client/unit-<firstUnitID>"), falling back to "modbus-client/unknown".
	unitTag := "unknown"
	if len(unitIDs) > 0 {
		unitTag = "unit-" + strconv.Itoa(int(unitIDs[0]))
	}
	ua := Sanitize("modbus-client/"+unitTag, MaxFieldBytes)

	claims := probe.RedeemedClaims
	hasToken := probe.TokenRedeemed && isValidHexCampaignID(claims.CampaignID)

	isWrite := probe.WriteAttempted
	isDeviceID := probe.DeviceIDProbed
	isRead := len(reads) > 0

	// Path priority: /modbus/write > /modbus/device-id > /modbus/read > /modbus.
	path := "/modbus"
	switch {
	case isWrite:
		path = "/modbus/write"
	case isDeviceID:
		path = "/modbus/device-id"
	case isRead:
		path = "/modbus/read"
	}

	primaryTarget := ""
	switch {
	case isWrite && len(writes) > 0:
		primaryTarget = writes[0]
	case isDeviceID:
		primaryTarget = "device-id"
	case isRead:
		primaryTarget = reads[0]
	case len(writes) > 0:
		primaryTarget = writes[0]
	}

	resourceID := ""
	switch {
	case primaryTarget != "":
		resourceID = primaryTarget
	case hasToken && claims.TokenID != "":
		resourceID = Sanitize(claims.TokenID, 64)
	case len(fcs) > 0:
		resourceID = fcs[0]
	case len(unitIDs) > 0:
		resourceID = unitTag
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
			it.Channel = scene.ChannelModbus
		}
		issued = append(issued, it)
	}
	if rawIssued := strings.TrimSpace(probe.TokenIssued); rawIssued != "" && len(issued) < maxDataDecoyIssuedItems {
		tid := ""
		ch := scene.ChannelModbus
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
			slot := "modbus:maint_token"
			if primaryTarget != "" {
				slot = Sanitize("modbus:"+primaryTarget, 64)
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
	if len(unitIDs) > 0 {
		uLim := min(len(unitIDs), 8)
		uStrs := make([]string, uLim)
		for i := 0; i < uLim; i++ {
			uStrs[i] = strconv.Itoa(int(unitIDs[i]))
		}
		writeField("units=%s", strings.Join(uStrs, ","))
	}
	if cmdCount > 0 {
		if len(fcs) > 0 {
			writeField("fcs=%d[%s]", cmdCount, strings.Join(fcs[:min(len(fcs), 8)], ","))
		} else {
			writeField("cmds=%d", cmdCount)
		}
	}
	if len(reads) > 0 {
		writeField("reads=%s", strings.Join(reads[:min(len(reads), 4)], ","))
	}
	if len(writes) > 0 {
		writeField("writes=%s", strings.Join(writes[:min(len(writes), 4)], ","))
	}
	if isDeviceID {
		writeField("device_id=true")
	}
	if isWrite {
		writeField("write=true")
	}
	if exCount > 0 {
		writeField("exceptions=%d", exCount)
	}
	switch {
	case hasToken:
		writeField("token=valid")
	case probe.ForgedToken:
		writeField("token=forged")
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
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [modbus_probe] %s (unit=%s, cmds=%d)", path, unitTag, cmdCount)
	switch {
	case isWrite:
		dedupDetail = primaryTarget
		if dedupDetail == "" {
			dedupDetail = "write"
		}
		extraAction = "modbus_write_attempt"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [modbus_probe] %s (Modbus-TCP PLC写入尝试 %s, unit=%s, cmds=%d)", path, dedupDetail, unitTag, cmdCount)
	case isDeviceID:
		dedupDetail = "device-id"
		extraAction = "modbus_device_id"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [modbus_probe] %s (PLC设备指纹侦察 0x2B/0x0E, unit=%s, cmds=%d)", path, unitTag, cmdCount)
	case isRead:
		dedupDetail = reads[0]
		extraAction = "modbus_register_read"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [modbus_probe] %s (PLC寄存器/线圈读取 %s, unit=%s, cmds=%d)", path, dedupDetail, unitTag, cmdCount)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "modbus_token_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [modbus_probe] %s (Modbus-TCP 伪造维护凭据, unit=%s)", path, unitTag)
	default:
		dedupDetail = unitTag
		extraAction = "modbus_probe"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [modbus_probe] %s (Modbus-TCP ICS/OT 线缆探测 unit=%s, cmds=%d)", path, unitTag, cmdCount)
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "MODBUS",
		path:          path,
		routeKind:     "modbus_decoy",
		probeCategory: "modbus_probe",
		protoLabel:    "Modbus-TCP",
		ownChannel:    scene.ChannelModbus,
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
		protoKind:     protoModbus,
	})
}
