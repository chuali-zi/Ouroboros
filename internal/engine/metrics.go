package engine

import (
	"math"
	"time"
)

// CanonicalSignalRules returns the 7 canonical active-defense signal rule IDs
// in their frozen OpenMetrics/Prometheus exposition order.
func CanonicalSignalRules() [7]string {
	return [7]string{
		SignalReconLureHit,
		SignalHoneyTokenIssued,
		SignalHoneyTokenRedeemed,
		SignalMultiWorkerCorrelate,
		SignalStatefulChainPivot,
		SignalDeepLoopEngaged,
		SignalExploitProbeCaptured,
	}
}

func newSignalsByRuleMap() map[string]uint64 {
	rules := CanonicalSignalRules()
	m := make(map[string]uint64, len(rules))
	for _, r := range rules {
		m[r] = 0
	}
	return m
}

// MetricsSnapshot is a point-in-time, lock-separated telemetry snapshot produced
// by Store.MetricsSnapshot for OpenMetrics/Prometheus exposition.
type MetricsSnapshot struct {
	Started                     time.Time
	Profile                     string
	ScenarioVersion             string
	Total                       Counters
	EventsTotal                 uint64
	EventsRetained              uint64
	EventsOverwritten           uint64
	ActiveCampaigns             int
	ActiveWorkers               int
	TotalSSHProbes              uint64
	TotalRedisProbes            uint64
	TotalPGProbes               uint64
	TotalDNSProbes              uint64
	TotalSMTPProbes             uint64
	TotalAIGatewayProbes        uint64
	TotalFrictionTokensInflated uint64
	TotalFedVerdictsIngested    uint64
	ActiveFedVerdicts           int
	TotalTLSFingerprints        uint64
	TotalWebSocketSessions      uint64
	TotalMySQLProbes            uint64
	TotalContainerAPIProbes     uint64
	TotalLDAPProbes             uint64
	TotalMemcachedProbes        uint64
	TotalVaultProbes            uint64
	TotalConsulProbes           uint64
	TotalEtcdProbes             uint64
	TotalAMQPProbes             uint64
	TotalSearchProbes           uint64
	TotalGRPCProbes             uint64
	TotalMQTTProbes             uint64
	TotalAgentTrapProbes        uint64
	TotalSOCKSProbes            uint64
	TotalMongoProbes            uint64
	TotalKafkaProbes            uint64
	TotalNATSProbes             uint64
	TotalRegistryProbes         uint64
	TotalModbusProbes           uint64
	TotalNavigatorExports       uint64
	AutonomousAgentsDetected    int
	LogRotations                uint64
	SignalsByRule               map[string]uint64
	SignalsRetained             uint64
	TotalEstClientTokens        uint64
	AvgEstADCR                  float64
	VerdictSubscribers          int
	VerdictCapacity             int
	VerdictDropped              uint64
	EpochEnabled                bool
	EpochCurrentIndex           int64
	EpochGraceSlots             int
}

// RecordNavigatorExport atomically increments the MITRE ATT&CK Navigator Layer
// v4.5 export counter without acquiring any mutex, preserving the 3-level lock
// invariant. Calling on a nil Store safely returns 0.
func (s *Store) RecordNavigatorExport() uint64 {
	if s == nil {
		return 0
	}
	return s.navigatorExports.Add(1)
}

func (s *Store) recordSignalLocked(sig Signal) Signal {
	sig = s.appendSignalLocked(sig)
	if s.signalsByRule == nil {
		s.signalsByRule = newSignalsByRuleMap()
	}
	s.signalsByRule[sig.Rule]++
	return sig
}

// MetricsSnapshot collects all strictly monotonic counters and live gauges for
// Prometheus/OpenMetrics exposition while preserving the 3-level lock invariant:
// EpochWindow, verdictHub.mu, and atomic sink/verdict/export counters are read
// outside Store.mu, and Campaign.serial is never acquired.
func (s *Store) MetricsSnapshot() MetricsSnapshot {
	// 1. Lock-free EpochWindow read outside Store.mu.
	ew := s.EpochWindow()

	// 2. verdictHub.mu and atomic counters read outside Store.mu (never nested).
	verdictSubs := s.VerdictSubscriberCount()
	verdictDropped := s.verdictDropped.Load()
	lw := s.logWritten.Load()
	ld := s.logDropped.Load()
	lr := s.logRotations.Load()
	ws := s.webhookSent.Load()
	we := s.webhookErrors.Load()
	wd := s.webhookDropped.Load()
	ne := s.navigatorExports.Load()

	// 3. Single Store.mu critical section; never acquires Campaign.serial or verdictHub.mu.
	s.mu.Lock()
	s.sweepLocked(s.now())

	activeFedVerdicts := len(s.fedVerdicts)
	tot := s.total
	tot.LogWritten = lw
	tot.LogDropped = ld
	tot.LogRotations = lr
	tot.WebhookSent = ws
	tot.WebhookErrors = we
	tot.WebhookDropped = wd
	tot.NavigatorExports = ne
	tot.FedVerdictsActive = uint64(activeFedVerdicts)

	eventsTotal := s.seq
	eventsRetained := min(s.seq, uint64(len(s.events)))
	eventsOverwritten := eventsTotal - eventsRetained
	signalsRetained := min(s.marks.seq, uint64(SignalLimit))

	sigCopy := newSignalsByRuleMap()
	for rule, cnt := range s.signalsByRule {
		sigCopy[rule] = cnt
	}

	activeCampaigns := len(s.live)
	activeWorkers := 0
	var adcrSum float64
	for _, c := range s.live {
		activeWorkers += c.summary.WorkerCount
		v := c.summary.Meter.EstADCR
		if !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0 {
			adcrSum += v
		}
	}
	avgADCR := 0.0
	if activeCampaigns > 0 {
		avgADCR = adcrSum / float64(activeCampaigns)
		if math.IsNaN(avgADCR) || math.IsInf(avgADCR, 0) || avgADCR < 0 {
			avgADCR = 0
		}
	}

	totalEstTokens := s.totalEstClientTokens
	totalSSH := s.totalSSHProbes
	totalRedis := s.totalRedisProbes
	totalPG := s.totalPGProbes
	totalDNS := s.totalDNSProbes
	totalSMTP := s.totalSMTPProbes
	totalAIGateway := s.totalAIGatewayProbes
	totalFrictionInflated := s.totalFrictionTokensInflated
	totalFedIngested := s.totalFedVerdictsIngested
	totalTLS := s.totalTLSFingerprints
	totalWS := s.totalWebSocketSessions
	totalMySQL := s.totalMySQLProbes
	totalContainerAPI := s.totalContainerAPIProbes
	totalLDAP := s.totalLDAPProbes
	totalMemcached := s.totalMemcachedProbes
	totalVault := s.totalVaultProbes
	totalConsul := s.totalConsulProbes
	totalEtcd := s.totalEtcdProbes
	totalAMQP := s.totalAMQPProbes
	totalSearch := s.totalSearchProbes
	totalGRPC := s.totalGRPCProbes
	totalMQTT := s.totalMQTTProbes
	totalAgentTrap := s.totalAgentTrapProbes
	totalSOCKS := s.totalSOCKSProbes
	totalMongo := s.totalMongoProbes
	totalKafka := s.totalKafkaProbes
	totalNATS := s.totalNATSProbes
	totalRegistry := s.totalRegistryProbes
	totalModbus := s.totalModbusProbes
	autonomousAgents := s.countActiveAutonomousLocked()
	started := s.started
	s.mu.Unlock()

	var epochEnabled bool
	var epochCurrentIndex int64
	var epochGraceSlots int
	if ew != nil && ew.Enabled {
		epochEnabled = true
		epochCurrentIndex = ew.Current.Index
		epochGraceSlots = ew.GraceLen
	}

	return MetricsSnapshot{
		Started:                     started,
		Profile:                     s.w.ID(),
		ScenarioVersion:             s.w.Version(),
		Total:                       tot,
		EventsTotal:                 eventsTotal,
		EventsRetained:              eventsRetained,
		EventsOverwritten:           eventsOverwritten,
		ActiveCampaigns:             activeCampaigns,
		ActiveWorkers:               activeWorkers,
		TotalSSHProbes:              totalSSH,
		TotalRedisProbes:            totalRedis,
		TotalPGProbes:               totalPG,
		TotalDNSProbes:              totalDNS,
		TotalSMTPProbes:             totalSMTP,
		TotalAIGatewayProbes:        totalAIGateway,
		TotalFrictionTokensInflated: totalFrictionInflated,
		TotalFedVerdictsIngested:    totalFedIngested,
		ActiveFedVerdicts:           activeFedVerdicts,
		TotalTLSFingerprints:        totalTLS,
		TotalWebSocketSessions:      totalWS,
		TotalMySQLProbes:            totalMySQL,
		TotalContainerAPIProbes:     totalContainerAPI,
		TotalLDAPProbes:             totalLDAP,
		TotalMemcachedProbes:        totalMemcached,
		TotalVaultProbes:            totalVault,
		TotalConsulProbes:           totalConsul,
		TotalEtcdProbes:             totalEtcd,
		TotalAMQPProbes:             totalAMQP,
		TotalSearchProbes:           totalSearch,
		TotalGRPCProbes:             totalGRPC,
		TotalMQTTProbes:             totalMQTT,
		TotalAgentTrapProbes:        totalAgentTrap,
		TotalSOCKSProbes:            totalSOCKS,
		TotalMongoProbes:            totalMongo,
		TotalKafkaProbes:            totalKafka,
		TotalNATSProbes:             totalNATS,
		TotalRegistryProbes:         totalRegistry,
		TotalModbusProbes:           totalModbus,
		TotalNavigatorExports:       ne,
		AutonomousAgentsDetected:    autonomousAgents,
		LogRotations:                lr,
		SignalsByRule:               sigCopy,
		SignalsRetained:             signalsRetained,
		TotalEstClientTokens:        totalEstTokens,
		AvgEstADCR:                  avgADCR,
		VerdictSubscribers:          verdictSubs,
		VerdictCapacity:             MaxVerdictSubscribers,
		VerdictDropped:              verdictDropped,
		EpochEnabled:                epochEnabled,
		EpochCurrentIndex:           epochCurrentIndex,
		EpochGraceSlots:             epochGraceSlots,
	}
}
