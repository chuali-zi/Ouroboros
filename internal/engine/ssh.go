package engine

import (
	"fmt"
	"time"
)

// SSHProbe carries sanitized RFC 4253 SSH decoy handshake and HASSH metadata
// captured by internal/sshdecoy.
type SSHProbe struct {
	IP           string
	ClientBanner string
	HASSH        string
	HASSHRaw     string
	BytesRead    int
	StallMS      int64
}

func (s *Store) acquireForSSH(ip, workerID string) (*campaign, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()

	// 1. Bind to an existing active campaign sharing this source IP (highest depth / most recent).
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

	// 2. Fallback to active campaign matching WorkerID.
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

	// 3. Allocate a new campaign.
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
	for s.live[cid] != nil {
		cid, ck, err = s.newCampaignIDLocked()
		if err != nil {
			return nil, now, err
		}
	}
	c := s.newCampaignLocked(cid, ck, now, 0)
	return c, now, nil
}

// RecordSSHProbe binds an SSH banner/HASSH probe to an existing active campaign
// sharing the source IP (or byWorker/new), emits exploit_probe_captured
// (category "ssh_probe"), updates CampaignSummary and CampaignMeter, appends a
// structured SSH Event, and fans out to JSONL/OCSF and Webhook v2 outside locks.
func (s *Store) RecordSSHProbe(probe SSHProbe) (Outcome, error) {
	var wallStart time.Time
	if !s.customClock {
		wallStart = time.Now()
	}

	ip := Sanitize(probe.IP, 64)
	banner := Sanitize(probe.ClientBanner, MaxFieldBytes)
	hassh := Sanitize(probe.HASSH, 64)
	hasshRaw := Sanitize(probe.HASSHRaw, MaxPayloadSampleBytes)
	ua := banner
	if ua == "" {
		ua = "ssh-client"
	}
	workerID := WorkerID(ip, ua)
	path := "/ssh"
	if hassh != "" {
		path = "/ssh/kexinit"
	}

	sample := banner
	if hassh != "" {
		sample = Sanitize(fmt.Sprintf("banner=%s hassh=%s raw=%s", banner, hassh, hasshRaw), MaxPayloadSampleBytes)
	}
	bytesRead := max(0, probe.BytesRead)
	stallMS := max(int64(0), probe.StallMS)

	c, startAt, err := s.acquireForSSH(ip, workerID)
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
			store:    s,
			camp:     c,
			now:      startAt,
			workerID: workerID,
			ip:       ip,
			step:     nextStep,
			epochWin: ew,
		}

		if c.upsertWorkerLocked(workerID, ip, ua, startAt, "") {
			newWorkerCt = 1
		}

		tx.probesAdded++
		c.probes++
		dedupKey := workerID + "|ssh_probe|" + path + "|" + hassh
		if c.dedup.markString(c.dedup.probes, dedupKey, maxProbesPerCamp) {
			evPts := []EvidencePoint{
				{Step: nextStep, WorkerID: workerID, Action: "ssh_probe", Object: path},
			}
			summary := fmt.Sprintf("捕获异常探测 [ssh_probe] %s", path)
			if hassh != "" {
				evPts = append(evPts, EvidencePoint{Step: nextStep, WorkerID: workerID, Action: "hassh", Object: hassh})
				summary = fmt.Sprintf("捕获异常探测 [ssh_probe] %s (HASSH=%s)", path, hassh)
			}
			tx.addPending(
				SignalExploitProbeCaptured,
				summary,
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
		stepEstTokens := c.recordCompoundTokensLocked(bytesRead)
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
		latencyMS := max(int64(0), endAt.Sub(startAt).Milliseconds()) + stallMS

		s.mu.Lock()
		defer s.mu.Unlock()

		s.byWorker[workerID] = campaignID
		c.summary.Steps = nextStep
		c.summary.Depth = finalDepth
		c.summary.Cycles = finalCycles
		c.summary.Last = endAt
		c.summary.Expires = s.deadline(c.summary.Start, endAt)
		c.summary.Bytes += bytesRead
		c.summary.WorkerCount = workerCount
		c.summary.Probes += tx.probesAdded
		c.summary.LastPath = path
		c.summary.Workers = snapWorkers
		c.summary.Tokens = snapTokens
		c.summary.VHosts = snapVHosts
		c.summary.Meter.DefenderExecUS += execUS
		c.summary.Meter.OutboundBytes += uint64(bytesRead)
		c.summary.Meter.StallMS += uint64(stallMS)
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
				IP:           ip,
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

		outEvent = Event{
			Seq:           eventSeq,
			At:            endAt,
			CampaignID:    campaignID,
			WorkerID:      workerID,
			IP:            ip,
			UserAgent:     ua,
			Method:        "SSH",
			Path:          path,
			PayloadSample: sample,
			RouteKind:     "ssh_decoy",
			ResourceID:    hassh,
			Depth:         finalDepth,
			Status:        200,
			LatencyMS:     latencyMS,
			Bytes:         bytesRead,
			Signals:       sigRules,
		}
		s.seq = eventSeq
		s.events[(eventSeq-1)%uint64(len(s.events))] = outEvent

		s.total.Workers += newWorkerCt
		s.total.Requests++
		s.total.Bytes += uint64(bytesRead)
		s.total.Probes += uint64(tx.probesAdded)
		s.total.DefenderExecUS += execUS
		s.total.StallMS += uint64(stallMS)
		s.total.FrictionTokensInflated += stepInflated
		s.totalEstClientTokens += stepEstTokens
		s.totalFrictionTokensInflated += stepInflated
		s.total.SSHProbes++
		s.totalSSHProbes++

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

	s.fanOutSinks(outEvent, outSignals, outWorkerCount, outCorrelatedIPs)
	s.publishVerdicts(outVerdicts)
	s.notifyLocalVerdicts(outLocalVerdicts)

	return Outcome{
		Action: ActionResult{
			Status:     200,
			RouteKind:  "ssh_decoy",
			ResourceID: hassh,
		},
		CampaignID: campaignID,
		WorkerID:   workerID,
		EventSeq:   outEvent.Seq,
		Depth:      outDepth,
	}, nil
}
