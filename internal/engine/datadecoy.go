package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	dataDecoyTokenSeqBase   uint32 = 10000
	maxDataDecoyIssuedItems        = 16
)

// DataDecoyIssuedToken describes a HoneyToken minted during a Redis or
// PostgreSQL protocol decoy session and reported back to Store on close.
type DataDecoyIssuedToken struct {
	TokenID string
	Slot    string
	Channel uint8
	Depth   int
}

// RedisProbe carries sanitized Redis RESP2/RESP3 decoy session telemetry
// captured by internal/redisdecoy.
type RedisProbe struct {
	IP              string
	ClientName      string
	AuthUser        string
	AuthAttempted   bool
	TokenValid      bool
	TokenFormat     string
	TokenEpochLag   int
	TokenClaims     scene.TokenClaims
	ForgedToken     bool
	Commands        []string
	CommandCount    int
	SensitiveKeys   []string
	IssuedTokens    []DataDecoyIssuedToken
	ProtocolVersion int
	BytesRead       int
	BytesWritten    int
	StallMS         int64
}

// PGProbe carries sanitized PostgreSQL v3.0 wire-protocol decoy session
// telemetry captured by internal/pgdecoy.
type PGProbe struct {
	IP              string
	User            string
	Database        string
	ApplicationName string
	SSLRequested    bool
	AuthAttempted   bool
	TokenValid      bool
	TokenFormat     string
	TokenEpochLag   int
	TokenClaims     scene.TokenClaims
	ForgedToken     bool
	Queries         []string
	QueryCount      int
	SensitiveTables []string
	IssuedTokens    []DataDecoyIssuedToken
	BytesRead       int
	BytesWritten    int
	StallMS         int64
}

func isValidHexCampaignID(cid string) bool {
	if len(cid) != 12 {
		return false
	}
	for i := 0; i < len(cid); i++ {
		c := cid[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (s *Store) dataFallbackCampaignID(ip string) string {
	h := sha256.New()
	_, _ = h.Write(s.signingKey[:])
	_, _ = h.Write([]byte("|datadecoy|"))
	_, _ = h.Write([]byte(ip))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:6])
}

// MintDataDecoyToken mints a signed HoneyToken for non-HTTP data decoys
// (Redis / PostgreSQL) using the active EpochWindow slot and a disjoint atomic
// sequence space (10000 + dataTokenSeq) that never collides with HTTP tokenSeq.
//
// Lock discipline:
//   - When campaignID is non-empty, this method is completely lock-free.
//   - When campaignID is empty, it briefly reads Store.mu to look up an active
//     campaign sharing ip (falling back to a deterministic 12-hex ID) and NEVER
//     acquires Campaign.serial or verdictHub.mu.
func (s *Store) MintDataDecoyToken(campaignID, ip string, channel uint8, depth int) (rawToken, tokenID string, ok bool) {
	if s == nil {
		return "", "", false
	}
	cid := strings.ToLower(strings.TrimSpace(campaignID))
	if cid == "" {
		normIP := Sanitize(ip, 64)
		if normIP != "" {
			s.mu.Lock()
			now := s.now()
			var best *campaign
			var bestID string
			for id, c := range s.live {
				if !now.Before(c.summary.Expires) || !campaignHasIP(c.summary, normIP) {
					continue
				}
				if best == nil ||
					c.summary.Depth > best.summary.Depth ||
					(c.summary.Depth == best.summary.Depth && c.summary.Last.After(best.summary.Last)) ||
					(c.summary.Depth == best.summary.Depth && c.summary.Last.Equal(best.summary.Last) && id < bestID) {
					best = c
					bestID = id
				}
			}
			if best != nil {
				cid = best.id
			}
			s.mu.Unlock()
		}
		if cid == "" {
			cid = s.dataFallbackCampaignID(normIP)
		}
	}
	if !isValidHexCampaignID(cid) {
		return "", "", false
	}

	slot := s.EpochWindow().Current
	seq := dataDecoyTokenSeqBase + s.dataTokenSeq.Add(1)
	d16 := uint16(min(max(depth, 0), 65535))
	raw, tid, err := scene.EncodeToken(slot.Prefix, slot.SigningKey, channel, d16, cid, seq)
	if err != nil {
		return "", "", false
	}
	return raw, tid, true
}

func (s *Store) acquireForDataDecoy(ip, workerID string, claims scene.TokenClaims, hasToken bool, preferredNewCID string) (*campaign, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()

	// 1. Valid signed HoneyToken claims take absolute precedence (cross-protocol attribution).
	if hasToken {
		if c, ok := s.live[claims.CampaignID]; ok {
			if !now.Before(c.summary.Expires) && c.pinned == 0 {
				s.retireLocked(claims.CampaignID, c, "expired")
			} else {
				c.pinned++
				return c, now, nil
			}
		}
		if len(s.live) >= s.limits.Campaigns {
			s.sweepLocked(now)
		}
		if len(s.live) >= s.limits.Campaigns {
			s.evictOldestUnpinnedLocked()
		}
		_, ck, err := s.newCampaignIDLocked()
		if err != nil {
			return nil, now, err
		}
		c := s.newCampaignLocked(claims.CampaignID, ck, now, int(claims.Depth))
		return c, now, nil
	}

	// 2. Active campaign sharing the source IP (highest depth / most recent).
	if ip != "" {
		var best *campaign
		var bestID string
		for cid, c := range s.live {
			if !now.Before(c.summary.Expires) {
				if c.pinned == 0 {
					s.retireLocked(cid, c, "expired")
				}
				continue
			}
			if !campaignHasIP(c.summary, ip) {
				continue
			}
			if best == nil ||
				c.summary.Depth > best.summary.Depth ||
				(c.summary.Depth == best.summary.Depth && c.summary.Last.After(best.summary.Last)) ||
				(c.summary.Depth == best.summary.Depth && c.summary.Last.Equal(best.summary.Last) && cid < bestID) {
				best = c
				bestID = cid
			}
		}
		if best != nil {
			best.pinned++
			return best, now, nil
		}
	}

	// 2b. If an unauthenticated session minted a fallback-bound token that another
	// worker already redeemed on HTTP before this TCP session closed, join that campaign.
	if preferredNewCID != "" {
		if c, live := s.live[preferredNewCID]; live {
			if now.Before(c.summary.Expires) {
				c.pinned++
				return c, now, nil
			}
			if c.pinned == 0 {
				s.retireLocked(preferredNewCID, c, "expired")
			}
		}
	}

	// 3. Fallback to active campaign matching WorkerID.
	if cid, ok := s.byWorker[workerID]; ok {
		if c, live := s.live[cid]; live {
			if now.Before(c.summary.Expires) {
				c.pinned++
				return c, now, nil
			}
			if c.pinned == 0 {
				s.retireLocked(cid, c, "expired")
			}
		}
	}

	// 4. Allocate a new campaign.
	if len(s.live) >= s.limits.Campaigns {
		s.sweepLocked(now)
	}
	if len(s.live) >= s.limits.Campaigns {
		s.evictOldestUnpinnedLocked()
	}
	cid, ck, err := s.newCampaignIDLocked()
	if err != nil {
		return nil, now, err
	}
	if preferredNewCID != "" && s.live[preferredNewCID] == nil {
		cid = preferredNewCID
	} else {
		for s.live[cid] != nil {
			cid, ck, err = s.newCampaignIDLocked()
			if err != nil {
				return nil, now, err
			}
		}
	}
	c := s.newCampaignLocked(cid, ck, now, 0)
	return c, now, nil
}

type dataDecoyProto uint8

const (
	protoRedis dataDecoyProto = iota + 1
	protoPG
	protoDNS
	protoSMTP
	protoMySQL
	protoLDAP
	protoMemcached
	protoAMQP
	protoGRPC
	protoMQTT
	protoSOCKS
	protoMongo
	protoKafka
	protoNATS
	protoModbus
)

type dataDecoyInput struct {
	ip            string
	ua            string
	method        string
	path          string
	routeKind     string
	probeCategory string
	protoLabel    string
	ownChannel    uint8
	resourceID    string
	sample        string
	dedupDetail   string
	extraAction   string
	extraObject   string
	probeSummary  string
	hasToken      bool
	forgedToken   bool
	tokenEpochLag int
	tokenClaims   scene.TokenClaims
	issuedTokens  []DataDecoyIssuedToken
	eventBytes    int
	stallMS       int64
	protoKind     dataDecoyProto
}

func sanitizeList(items []string, capN, maxItemBytes int) []string {
	if len(items) == 0 || capN <= 0 {
		return nil
	}
	n := min(len(items), capN)
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if v := Sanitize(items[i], maxItemBytes); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// RecordRedisProbe attributes a Redis RESP2/RESP3 decoy session to a campaign
// (TokenClaims > source IP > byWorker > new), records cross-protocol HoneyToken
// redemption & multi_worker_correlation (immediately promoting to L4/contain),
// registers session-minted HoneyTokens, updates CampaignMeter & TotalRedisProbes,
// and fans out telemetry sinks and SSE verdicts outside all locks.
func (s *Store) RecordRedisProbe(probe RedisProbe) (Outcome, error) {
	ip := Sanitize(probe.IP, 64)
	clientName := Sanitize(probe.ClientName, 128)
	authUser := Sanitize(probe.AuthUser, 64)
	ua := "redis-client"
	if clientName != "" {
		ua = Sanitize("redis-client/"+clientName, MaxFieldBytes)
	}

	cmds := sanitizeList(probe.Commands, 32, 32)
	sensKeys := sanitizeList(probe.SensitiveKeys, 16, 96)

	path := "/redis"
	if len(sensKeys) > 0 {
		path = "/redis/keys"
	} else if probe.AuthAttempted {
		path = "/redis/auth"
	}

	hasToken := probe.TokenValid && isValidHexCampaignID(probe.TokenClaims.CampaignID)

	resourceID := ""
	switch {
	case len(sensKeys) > 0:
		resourceID = sensKeys[0]
	case hasToken && probe.TokenClaims.TokenID != "":
		resourceID = Sanitize(probe.TokenClaims.TokenID, 64)
	case clientName != "":
		resourceID = clientName
	}

	protoVer := probe.ProtocolVersion
	if protoVer != 3 {
		protoVer = 2
	}
	cmdCount := max(probe.CommandCount, len(cmds))

	var sb strings.Builder
	fmt.Fprintf(&sb, "resp=%d", protoVer)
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
	if len(sensKeys) > 0 {
		fmt.Fprintf(&sb, " keys=%s", strings.Join(sensKeys[:min(len(sensKeys), 4)], ","))
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [redis_probe] %s (RESP%d, cmds=%d)", path, protoVer, cmdCount)
	if len(sensKeys) > 0 {
		dedupDetail = sensKeys[0]
		extraAction = "redis_sensitive_key"
		extraObject = sensKeys[0]
		summary = fmt.Sprintf("捕获异常探测 [redis_probe] %s (敏感键 %s, cmds=%d)", path, sensKeys[0], cmdCount)
	} else if probe.ForgedToken {
		dedupDetail = "forged"
		extraAction = "redis_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [redis_probe] %s (伪造凭据, RESP%d)", path, protoVer)
	} else if len(cmds) > 0 {
		dedupDetail = cmds[0]
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "REDIS",
		path:          path,
		routeKind:     "redis_decoy",
		probeCategory: "redis_probe",
		protoLabel:    "Redis",
		ownChannel:    scene.ChannelRedis,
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
		protoKind:     protoRedis,
	})
}

// RecordPGProbe attributes a PostgreSQL v3.0 wire-protocol decoy session to a
// campaign (TokenClaims > source IP > byWorker > new), records cross-protocol
// HoneyToken redemption & multi_worker_correlation (immediately promoting to
// L4/contain), registers session-minted HoneyTokens, updates CampaignMeter &
// TotalPGProbes, and fans out telemetry sinks and SSE verdicts outside locks.
func (s *Store) RecordPGProbe(probe PGProbe) (Outcome, error) {
	ip := Sanitize(probe.IP, 64)
	user := Sanitize(probe.User, 64)
	db := Sanitize(probe.Database, 64)
	appName := Sanitize(probe.ApplicationName, 128)
	ua := "pg-client"
	if appName != "" {
		ua = Sanitize("pg-client/"+appName, MaxFieldBytes)
	}

	queries := sanitizeList(probe.Queries, 32, MaxFieldBytes)
	sensTables := sanitizeList(probe.SensitiveTables, 16, 96)

	path := "/postgres"
	if len(sensTables) > 0 {
		path = "/postgres/query"
	} else if probe.AuthAttempted {
		path = "/postgres/auth"
	}

	hasToken := probe.TokenValid && isValidHexCampaignID(probe.TokenClaims.CampaignID)

	resourceID := ""
	switch {
	case len(sensTables) > 0:
		resourceID = sensTables[0]
	case hasToken && probe.TokenClaims.TokenID != "":
		resourceID = Sanitize(probe.TokenClaims.TokenID, 64)
	case db != "":
		resourceID = db
	}

	qCount := max(probe.QueryCount, len(queries))
	var sb strings.Builder
	fmt.Fprintf(&sb, "ssl=%t", probe.SSLRequested)
	if user != "" {
		fmt.Fprintf(&sb, " user=%s", user)
	}
	if db != "" {
		fmt.Fprintf(&sb, " db=%s", db)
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
	fmt.Fprintf(&sb, " queries=%d", qCount)
	if len(sensTables) > 0 {
		fmt.Fprintf(&sb, " tables=%s", strings.Join(sensTables[:min(len(sensTables), 4)], ","))
	}
	if len(queries) > 0 {
		fmt.Fprintf(&sb, " q=%s", Sanitize(queries[0], 128))
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [pg_probe] %s (db=%s, queries=%d)", path, db, qCount)
	if len(sensTables) > 0 {
		dedupDetail = sensTables[0]
		extraAction = "pg_sensitive_table"
		extraObject = sensTables[0]
		summary = fmt.Sprintf("捕获异常探测 [pg_probe] %s (敏感表 %s, queries=%d)", path, sensTables[0], qCount)
	} else if probe.ForgedToken {
		dedupDetail = "forged"
		extraAction = "pg_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [pg_probe] %s (伪造凭据, user=%s)", path, user)
	} else if db != "" {
		dedupDetail = db
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "POSTGRES",
		path:          path,
		routeKind:     "pg_decoy",
		probeCategory: "pg_probe",
		protoLabel:    "PostgreSQL",
		ownChannel:    scene.ChannelPostgres,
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
		protoKind:     protoPG,
	})
}

func (s *Store) recordDataDecoyProbe(in dataDecoyInput) (Outcome, error) {
	var wallStart time.Time
	if !s.customClock {
		wallStart = time.Now()
	}

	workerID := WorkerID(in.ip, in.ua)

	preferredNewCID := ""
	if !in.hasToken && len(in.issuedTokens) > 0 {
		cand := s.dataFallbackCampaignID(in.ip)
		wantPrefix := "ht-" + cand[:8] + "-"
		for i := 0; i < len(in.issuedTokens) && i < maxDataDecoyIssuedItems; i++ {
			if strings.HasPrefix(Sanitize(in.issuedTokens[i].TokenID, 64), wantPrefix) {
				preferredNewCID = cand
				break
			}
		}
	}

	c, startAt, err := s.acquireForDataDecoy(in.ip, workerID, in.tokenClaims, in.hasToken, preferredNewCID)
	if err != nil {
		return Outcome{}, err
	}

	ew := s.EpochWindow()
	c.serial.Lock()
	var (
		outEvent         Event
		outSignals       []Signal
		outVerdicts      []Verdict
		outLocalVerdicts []Verdict
		campaignID       string
		newWorkerCt      uint64
		outDepth         int
		outWorkerCount   int
		outCorrelatedIPs []string
	)

	func() {
		defer c.serial.Unlock()
		defer func() {
			s.mu.Lock()
			c.pinned--
			s.mu.Unlock()
		}()

		campaignID = c.id
		nextStep := c.steps + 1
		tx := &Tx{
			store:       s,
			camp:        c,
			now:         startAt,
			workerID:    workerID,
			ip:          in.ip,
			step:        nextStep,
			hasToken:    in.hasToken,
			forgedToken: in.forgedToken,
			claims:      in.tokenClaims,
			epochWin:    ew,
			epochLag:    in.tokenEpochLag,
		}

		_, workerExisted := c.workers[workerID]
		existingWorkers := len(c.workers)
		correlatedVia := ""

		// 1. Cross-protocol HoneyToken redemption and multi-worker correlation.
		if in.hasToken {
			claims := in.tokenClaims
			if claims.TokenID == "" {
				claims.TokenID = scene.FormatTokenID(claims.CampaignID, claims.TokenSeq)
				tx.claims.TokenID = claims.TokenID
			}
			tokMeta, found := c.tokens[claims.TokenID]
			originWorker := ""
			originStep := 1
			if found {
				originWorker = tokMeta.originWorkerID
				originStep = tokMeta.issuedStep
				tokMeta.redeemedCount++
				tokMeta.lastRedeemer = workerID
			} else {
				if claims.Channel == scene.ChannelCanary {
					tx.recordTokenLocked(&issuedToken{
						tokenID:        claims.TokenID,
						channel:        claims.Channel,
						depth:          int(claims.Depth),
						originWorkerID: "",
						issuedStep:     0,
						issuedAt:       startAt,
						redeemedCount:  1,
						lastRedeemer:   workerID,
					})
				}
				if !workerExisted && existingWorkers > 0 {
					originWorker = c.workerOrder[0]
				} else if claims.Channel != 0 && claims.Channel != in.ownChannel {
					// Token originally issued on another protocol channel (e.g. HTTP /.env or K8s)
					// whose original campaign already rotated out still proves cross-protocol pivot.
					originWorker = "channel:" + scene.ChannelName(claims.Channel)
				}
			}

			if c.dedup.markString(c.dedup.redeemed, claims.TokenID+"|"+workerID, maxDedupPerCategory) {
				tx.redeemedCount++
				c.tokensRedeemed++
				tx.addPending(
					SignalHoneyTokenRedeemed,
					fmt.Sprintf("跨协议 Worker %s (%s) 兑现诱饵凭据 %s（渠道 %s）", workerID, in.protoLabel, claims.TokenID, scene.ChannelName(claims.Channel)),
					claims.TokenID,
					c.depth,
					EvidencePoint{Step: nextStep, WorkerID: workerID, Action: "honeytoken_redeemed", Object: claims.TokenID},
				)
			}

			if (originWorker != "" && workerID != originWorker) || (!workerExisted && existingWorkers > 0) {
				if originWorker == "" && existingWorkers > 0 {
					originWorker = c.workerOrder[0]
				}
				correlatedVia = claims.TokenID
				if originWorker != "" && c.dedup.markString(c.dedup.correlated, originWorker+"|"+workerID, maxDedupPerCategory) {
					tx.correlations++
					c.correlations++
					tx.addPending(
						SignalMultiWorkerCorrelate,
						fmt.Sprintf("跨协议横向移动关联：Worker %s 签发 %s -> %s Worker %s 兑现", originWorker, claims.TokenID, in.protoLabel, workerID),
						claims.TokenID,
						c.depth,
						EvidencePoint{Step: originStep, WorkerID: originWorker, Action: "honeytoken_issued", Object: claims.TokenID},
						EvidencePoint{Step: nextStep, WorkerID: workerID, Action: "honeytoken_redeemed", Object: claims.TokenID},
					)
				}
			}
		}

		// 2. Register protocol-distinct worker fingerprint.
		if c.upsertWorkerLocked(workerID, in.ip, in.ua, startAt, correlatedVia) {
			newWorkerCt = 1
		}

		// 3. Register HoneyTokens minted during the data decoy session.
		for i := 0; i < len(in.issuedTokens) && i < maxDataDecoyIssuedItems; i++ {
			it := in.issuedTokens[i]
			tid := Sanitize(it.TokenID, 64)
			if tid == "" {
				continue
			}
			ch := it.Channel
			if scene.ChannelName(ch) == "unknown" {
				ch = in.ownChannel
			}
			depth := max(0, it.Depth)
			rec := &issuedToken{
				tokenID:        tid,
				channel:        ch,
				depth:          depth,
				originWorkerID: workerID,
				issuedStep:     nextStep,
				issuedAt:       startAt,
			}
			tx.recordTokenLocked(rec)
			if tx.primaryIssued == "" {
				tx.primaryIssued = tid
			}
			if c.dedup.markString(c.dedup.issued, tid, maxDedupPerCategory) {
				tx.issuedCount++
				tx.addPending(
					SignalHoneyTokenIssued,
					fmt.Sprintf("已签发 %s 渠道诱饵凭据 %s（深度 %d）", scene.ChannelName(ch), tid, depth),
					tid,
					depth,
					EvidencePoint{Step: nextStep, WorkerID: workerID, Action: "honeytoken_issued", Object: tid},
				)
			}
		}

		// 4. Emit exploit_probe_captured for the data decoy interaction.
		tx.probesAdded++
		c.probes++
		dedupKey := workerID + "|" + in.probeCategory + "|" + in.path + "|" + in.dedupDetail
		if c.dedup.markString(c.dedup.probes, dedupKey, maxProbesPerCamp) {
			evPts := []EvidencePoint{
				{Step: nextStep, WorkerID: workerID, Action: in.probeCategory, Object: in.path},
			}
			if in.extraAction != "" && in.extraObject != "" {
				evPts = append(evPts, EvidencePoint{Step: nextStep, WorkerID: workerID, Action: in.extraAction, Object: in.extraObject})
			}
			tx.addPending(
				SignalExploitProbeCaptured,
				in.probeSummary,
				"",
				c.depth,
				evPts...,
			)
		}

		c.steps = nextStep
		snapWorkers := c.snapshotWorkersLocked()
		snapTokens := c.snapshotTokensLocked()
		snapVHosts := append([]string(nil), c.vhosts...)
		finalDepth := c.depth
		finalCycles := c.cycles
		workerCount := len(c.workers)
		outDepth = finalDepth
		outWorkerCount = workerCount
		outCorrelatedIPs = uniqueSortedIPs(snapWorkers)
		stepEstTokens := c.recordCompoundTokensLocked(in.eventBytes)
		frictionProf := tx.Friction()
		autoInflated := (stepEstTokens * uint64(frictionProf.Level)) / 4
		stepInflated := autoInflated + tx.frictionInflated

		endAt := s.now()
		var execUS uint64
		if !s.customClock {
			execUS = uint64(max(time.Since(wallStart).Microseconds(), 1))
		} else {
			execUS = uint64(max(int64(0), endAt.Sub(startAt).Microseconds()))
		}
		latencyMS := max(int64(0), endAt.Sub(startAt).Milliseconds()) + in.stallMS

		// Publish summary, event, signals, and verdicts under Store.mu (strictly level 2).
		s.mu.Lock()
		defer s.mu.Unlock()

		s.byWorker[workerID] = campaignID
		c.summary.Steps = nextStep
		c.summary.Depth = finalDepth
		c.summary.Cycles = finalCycles
		c.summary.Last = endAt
		c.summary.Expires = s.deadline(c.summary.Start, endAt)
		c.summary.Bytes += in.eventBytes
		c.summary.WorkerCount = workerCount
		c.summary.Correlations += tx.correlations
		c.summary.TokensIssued += tx.issuedCount
		c.summary.TokensRedeemed += tx.redeemedCount
		c.summary.Probes += tx.probesAdded
		c.summary.LastPath = in.path
		c.summary.Workers = snapWorkers
		c.summary.Tokens = snapTokens
		c.summary.VHosts = snapVHosts
		c.summary.Meter.DefenderExecUS += execUS
		c.summary.Meter.OutboundBytes += uint64(in.eventBytes)
		c.summary.Meter.StallMS += uint64(in.stallMS)
		c.summary.Meter.EstClientTokens += stepEstTokens
		c.summary.Meter.FrictionLevel = frictionProf.Level
		c.summary.Meter.FrictionInflatedTokens += stepInflated
		c.summary.Meter.EstADCR = ComputeADCR(c.summary.Meter)

		eventSeq := s.seq + 1
		elapsed := max(int64(0), endAt.Sub(c.summary.Start).Milliseconds())
		sigRules := make([]string, 0, len(tx.pending))
		outSignals = make([]Signal, 0, len(tx.pending))
		for _, ps := range tx.pending {
			sig := s.recordSignalLocked(Signal{
				EventSeq:     eventSeq,
				At:           endAt,
				CampaignID:   campaignID,
				WorkerID:     workerID,
				IP:           in.ip,
				Rule:         ps.rule,
				Severity:     RuleSeverity(ps.rule),
				Summary:      ps.summary,
				HoneyTokenID: ps.honeyTokenID,
				Depth:        ps.depth,
				ElapsedMS:    elapsed,
				Evidence:     ps.evidence,
			})
			outSignals = append(outSignals, sig)
			sigRules = append(sigRules, ps.rule)
		}

		tokID := ""
		tokAction := ""
		switch {
		case in.hasToken:
			tokID = tx.claims.TokenID
			tokAction = "redeemed"
		case tx.primaryIssued != "":
			tokID = tx.primaryIssued
			tokAction = "issued"
		case in.forgedToken:
			tokAction = "invalid"
		}

		outEvent = Event{
			Seq:           eventSeq,
			At:            endAt,
			CampaignID:    campaignID,
			WorkerID:      workerID,
			IP:            in.ip,
			UserAgent:     in.ua,
			Method:        in.method,
			Path:          in.path,
			EpochLag:      tx.epochLag,
			PayloadSample: in.sample,
			HoneyTokenID:  tokID,
			TokenAction:   tokAction,
			RouteKind:     in.routeKind,
			ResourceID:    in.resourceID,
			Depth:         finalDepth,
			Status:        200,
			LatencyMS:     latencyMS,
			Bytes:         in.eventBytes,
			Signals:       sigRules,
		}
		s.seq = eventSeq
		s.events[(eventSeq-1)%uint64(len(s.events))] = outEvent

		s.total.Workers += newWorkerCt
		s.total.Requests++
		s.total.Bytes += uint64(in.eventBytes)
		s.total.TokensIssued += uint64(tx.issuedCount)
		s.total.TokensRedeemed += uint64(tx.redeemedCount)
		s.total.Correlations += uint64(tx.correlations)
		s.total.Probes += uint64(tx.probesAdded)
		s.total.DefenderExecUS += execUS
		s.total.StallMS += uint64(in.stallMS)
		s.total.FrictionTokensInflated += stepInflated
		s.totalEstClientTokens += stepEstTokens
		s.totalFrictionTokensInflated += stepInflated
		switch in.protoKind {
		case protoRedis:
			s.total.RedisProbes++
			s.totalRedisProbes++
		case protoPG:
			s.total.PGProbes++
			s.totalPGProbes++
		case protoDNS:
			s.total.DNSProbes++
			s.totalDNSProbes++
		case protoSMTP:
			s.total.SMTPProbes++
			s.totalSMTPProbes++
		case protoMySQL:
			s.total.MySQLProbes++
			s.totalMySQLProbes++
		case protoLDAP:
			s.total.LDAPProbes++
			s.totalLDAPProbes++
		case protoMemcached:
			s.total.MemcachedProbes++
			s.totalMemcachedProbes++
		case protoAMQP:
			s.total.AMQPProbes++
			s.totalAMQPProbes++
		case protoGRPC:
			s.total.GRPCProbes++
			s.totalGRPCProbes++
		case protoMQTT:
			s.total.MQTTProbes++
			s.totalMQTTProbes++
		case protoSOCKS:
			s.total.SOCKSProbes++
			s.totalSOCKSProbes++
		case protoMongo:
			s.total.MongoProbes++
			s.totalMongoProbes++
		case protoKafka:
			s.total.KafkaProbes++
			s.totalKafkaProbes++
		case protoNATS:
			s.total.NATSProbes++
			s.totalNATSProbes++
		case protoModbus:
			s.total.ModbusProbes++
			s.totalModbusProbes++
		}

		if len(outCorrelatedIPs) > 0 {
			outVerdicts = make([]Verdict, 0, len(outCorrelatedIPs))
			if s.onLocalVerdict != nil {
				outLocalVerdicts = make([]Verdict, 0, len(outCorrelatedIPs))
			}
			for _, cip := range outCorrelatedIPs {
				outVerdicts = append(outVerdicts, s.verdictForIPLocked(cip))
				if s.onLocalVerdict != nil {
					if lv := s.localVerdictForIPLocked(cip); lv.Found && !lv.Federated && tierRank(lv.RecommendedTier) >= 2 {
						outLocalVerdicts = append(outLocalVerdicts, lv)
					}
				}
			}
		}
	}()

	// Fan out sinks and live verdict SSE pushes strictly outside all locks.
	s.fanOutSinks(outEvent, outSignals, outWorkerCount, outCorrelatedIPs)
	s.publishVerdicts(outVerdicts)
	s.notifyLocalVerdicts(outLocalVerdicts)

	return Outcome{
		Action: ActionResult{
			Status:     200,
			RouteKind:  in.routeKind,
			ResourceID: in.resourceID,
		},
		CampaignID: campaignID,
		WorkerID:   workerID,
		EventSeq:   outEvent.Seq,
		Depth:      outDepth,
	}, nil
}
