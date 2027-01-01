package engine

import (
	"crypto/sha1"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// STIXMediaType is the official OASIS STIX 2.1 HTTP media type.
const STIXMediaType = "application/stix+json;version=2.1"

// OASIS STIX 2.1 UUIDv5 namespace: 00abedf4-9b69-4c74-a520-7b1005936e1c.
var stixNamespaceUUID = [16]byte{
	0x00, 0xab, 0xed, 0xf4,
	0x9b, 0x69,
	0x4c, 0x74,
	0xa5, 0x20,
	0x7b, 0x10, 0x05, 0x93, 0x6e, 0x1c,
}

// STIXBundle is a standards-native OASIS STIX 2.1 Bundle container.
type STIXBundle struct {
	Type    string       `json:"type"` // "bundle"
	ID      string       `json:"id"`   // "bundle--<uuidv5>"
	Objects []STIXObject `json:"objects"`
}

// STIXObject represents a STIX 2.1 Domain Object (SDO), Cyber-observable Object
// (SCO), or Relationship Object (SRO) serialized within a STIXBundle.
type STIXObject struct {
	Type                string   `json:"type"`
	SpecVersion         string   `json:"spec_version"` // "2.1"
	ID                  string   `json:"id"`
	Created             string   `json:"created,omitempty"`
	Modified            string   `json:"modified,omitempty"`
	CreatedByRef        string   `json:"created_by_ref,omitempty"`
	Name                string   `json:"name,omitempty"`
	Description         string   `json:"description,omitempty"`
	IdentityClass       string   `json:"identity_class,omitempty"`
	InfrastructureTypes []string `json:"infrastructure_types,omitempty"`
	IndicatorTypes      []string `json:"indicator_types,omitempty"`
	Pattern             string   `json:"pattern,omitempty"`
	PatternType         string   `json:"pattern_type,omitempty"`
	ValidFrom           string   `json:"valid_from,omitempty"`
	Confidence          int      `json:"confidence,omitempty"`
	Labels              []string `json:"labels,omitempty"`
	FirstObserved       string   `json:"first_observed,omitempty"`
	LastObserved        string   `json:"last_observed,omitempty"`
	NumberObserved      int      `json:"number_observed,omitempty"`
	ObjectRefs          []string `json:"object_refs,omitempty"`
	Value               string   `json:"value,omitempty"` // ipv4-addr / ipv6-addr SCO
	RelationshipType    string   `json:"relationship_type,omitempty"`
	SourceRef           string   `json:"source_ref,omitempty"`
	TargetRef           string   `json:"target_ref,omitempty"`
	XOuroborosJA4       []string `json:"x_ouroboros_ja4,omitempty"`
}

// STIXID generates a deterministic RFC 4122 UUIDv5 STIX 2.1 identifier
// ("<objType>--<uuidv5>") using SHA-1 and the OASIS STIX 2.1 namespace UUID
// (00abedf4-9b69-4c74-a520-7b1005936e1c).
func STIXID(objType, seed string) string {
	h := sha1.New()
	_, _ = h.Write(stixNamespaceUUID[:])
	_, _ = h.Write([]byte(seed))
	sum := h.Sum(nil)

	var u [16]byte
	copy(u[:], sum[:16])
	// RFC 4122 §4.3: version 5 (0101) and RFC 4122 variant (10xx).
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80

	return fmt.Sprintf("%s--%08x-%04x-%04x-%04x-%012x",
		objType, u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// ExportSTIX21 returns a deterministic STIX 2.1 Bundle derived from the current
// Store snapshot.
func (s *Store) ExportSTIX21() STIXBundle {
	if s == nil {
		return ExportSTIX21FromSnapshot(Snapshot{})
	}
	return ExportSTIX21FromSnapshot(s.Snapshot())
}

type stixIP struct {
	objType string
	value   string
	id      string
}

// ExportSTIX21FromSnapshot builds a deterministic OASIS STIX 2.1 Bundle using
// strictly the exported fields of Snapshot.
func ExportSTIX21FromSnapshot(snap Snapshot) STIXBundle {
	profile := strings.TrimSpace(snap.Profile)
	domain := strings.TrimSpace(snap.Domain)
	product := strings.TrimSpace(snap.Product)
	version := strings.TrimSpace(snap.Version)

	baseTime := snap.Started
	if baseTime.IsZero() {
		baseTime = snap.At
	}
	baseTS := formatSTIXTime(baseTime)

	identityID := STIXID("identity", "identity|"+profile+"|"+domain)
	infraID := STIXID("infrastructure", "infrastructure|"+profile+"|"+domain)

	identityName := "Ouroboros Active-Defense Sensor"
	if domain != "" {
		identityName = fmt.Sprintf("Ouroboros Sensor (%s)", domain)
	}
	identityDesc := "Synthetic active-defense deception telemetry producer"
	if profile != "" || domain != "" {
		identityDesc = fmt.Sprintf("Active-defense deception sensor for profile %s (%s)", profile, domain)
	}

	infraName := product
	if infraName == "" {
		infraName = "Deception Decoy Infrastructure"
	}
	if domain != "" {
		infraName = fmt.Sprintf("%s (%s)", infraName, domain)
	}
	infraDesc := "Active-defense deception decoy surface"
	if domain != "" || profile != "" {
		infraDesc = fmt.Sprintf("Deception decoy infrastructure for domain %s (profile %s, version %s)", domain, profile, version)
	}

	identityObj := STIXObject{
		Type:          "identity",
		SpecVersion:   "2.1",
		ID:            identityID,
		Created:       baseTS,
		Modified:      baseTS,
		Name:          identityName,
		Description:   identityDesc,
		IdentityClass: "system",
	}

	infraObj := STIXObject{
		Type:                "infrastructure",
		SpecVersion:         "2.1",
		ID:                  infraID,
		Created:             baseTS,
		Modified:            baseTS,
		CreatedByRef:        identityID,
		Name:                infraName,
		Description:         infraDesc,
		InfrastructureTypes: []string{"deception-decoy"},
	}

	// Collect unique campaigns (Active takes precedence over Recent if ever duplicated).
	campByID := make(map[string]CampaignSummary, len(snap.Active)+len(snap.Recent))
	for _, c := range snap.Recent {
		if c.ID != "" {
			campByID[c.ID] = c
		}
	}
	for _, c := range snap.Active {
		if c.ID != "" {
			campByID[c.ID] = c
		}
	}
	campaigns := make([]CampaignSummary, 0, len(campByID))
	for _, c := range campByID {
		campaigns = append(campaigns, c)
	}
	slices.SortFunc(campaigns, func(a, b CampaignSummary) int {
		return strings.Compare(a.ID, b.ID)
	})

	// Index per-campaign signals and event-level IP/route context from Snapshot.
	campRules := make(map[string]map[string]bool)
	campMaxSev := make(map[string]string)
	campExtraIPs := make(map[string][]string)
	campHasSSH := make(map[string]bool)
	campHasRedis := make(map[string]bool)
	campHasPG := make(map[string]bool)
	campHasDNS := make(map[string]bool)
	campHasSMTP := make(map[string]bool)
	campHasAIGateway := make(map[string]bool)
	campHasWS := make(map[string]bool)
	campHasMySQL := make(map[string]bool)
	campHasContainerAPI := make(map[string]bool)
	campHasLDAP := make(map[string]bool)
	campHasMemcached := make(map[string]bool)
	campHasVault := make(map[string]bool)
	campHasConsul := make(map[string]bool)
	campHasEtcd := make(map[string]bool)
	campHasAMQP := make(map[string]bool)
	campHasSearch := make(map[string]bool)
	campHasGRPC := make(map[string]bool)
	campHasMQTT := make(map[string]bool)
	campHasAgentTrap := make(map[string]bool)
	campHasSOCKS := make(map[string]bool)
	campHasMongo := make(map[string]bool)
	campHasKafka := make(map[string]bool)
	campHasNATS := make(map[string]bool)
	campHasRegistry := make(map[string]bool)
	campHasModbus := make(map[string]bool)
	campJA4s := make(map[string]map[string]bool)

	for _, sig := range snap.Signals.Items {
		if sig.CampaignID == "" {
			continue
		}
		if sig.Rule != "" {
			if campRules[sig.CampaignID] == nil {
				campRules[sig.CampaignID] = make(map[string]bool)
			}
			campRules[sig.CampaignID][sig.Rule] = true
		}
		if severityRank(sig.Severity) > severityRank(campMaxSev[sig.CampaignID]) {
			campMaxSev[sig.CampaignID] = sig.Severity
		}
		if sig.IP != "" {
			campExtraIPs[sig.CampaignID] = append(campExtraIPs[sig.CampaignID], sig.IP)
		}
	}
	for _, ev := range snap.Events {
		if ev.CampaignID == "" {
			continue
		}
		if ev.IP != "" {
			campExtraIPs[ev.CampaignID] = append(campExtraIPs[ev.CampaignID], ev.IP)
		}
		if ev.JA4 != "" {
			if campJA4s[ev.CampaignID] == nil {
				campJA4s[ev.CampaignID] = make(map[string]bool)
			}
			campJA4s[ev.CampaignID][ev.JA4] = true
		}
		switch {
		case ev.RouteKind == "ssh_decoy":
			campHasSSH[ev.CampaignID] = true
		case ev.RouteKind == "redis_decoy":
			campHasRedis[ev.CampaignID] = true
		case ev.RouteKind == "pg_decoy":
			campHasPG[ev.CampaignID] = true
		case ev.RouteKind == "dns_decoy":
			campHasDNS[ev.CampaignID] = true
		case ev.RouteKind == "smtp_decoy":
			campHasSMTP[ev.CampaignID] = true
		case ev.RouteKind == "ws_decoy":
			campHasWS[ev.CampaignID] = true
		case ev.RouteKind == "mysql_decoy":
			campHasMySQL[ev.CampaignID] = true
		case ev.RouteKind == "ldap_decoy":
			campHasLDAP[ev.CampaignID] = true
		case ev.RouteKind == "memcached_decoy":
			campHasMemcached[ev.CampaignID] = true
		case ev.RouteKind == "amqp_decoy":
			campHasAMQP[ev.CampaignID] = true
		case ev.RouteKind == "grpc_decoy":
			campHasGRPC[ev.CampaignID] = true
		case ev.RouteKind == "mqtt_decoy":
			campHasMQTT[ev.CampaignID] = true
		case ev.RouteKind == "socks_decoy":
			campHasSOCKS[ev.CampaignID] = true
		case ev.RouteKind == "mongo_decoy" || strings.EqualFold(ev.Method, "MONGODB"):
			campHasMongo[ev.CampaignID] = true
		case ev.RouteKind == "kafka_decoy" || strings.EqualFold(ev.Method, "KAFKA"):
			campHasKafka[ev.CampaignID] = true
		case ev.RouteKind == "nats_decoy" || strings.EqualFold(ev.Method, "NATS"):
			campHasNATS[ev.CampaignID] = true
		case ev.RouteKind == "modbus_decoy" || strings.EqualFold(ev.Method, "MODBUS"):
			campHasModbus[ev.CampaignID] = true
		case strings.HasPrefix(ev.RouteKind, "registry_"):
			campHasRegistry[ev.CampaignID] = true
		case strings.HasPrefix(ev.RouteKind, "container_api_"):
			campHasContainerAPI[ev.CampaignID] = true
		case strings.HasPrefix(ev.RouteKind, "ai_gateway"):
			campHasAIGateway[ev.CampaignID] = true
		case strings.HasPrefix(ev.RouteKind, "vault_"):
			campHasVault[ev.CampaignID] = true
		case strings.HasPrefix(ev.RouteKind, "consul_"):
			campHasConsul[ev.CampaignID] = true
		case strings.HasPrefix(ev.RouteKind, "etcd_"):
			campHasEtcd[ev.CampaignID] = true
		case strings.HasPrefix(ev.RouteKind, "search_"):
			campHasSearch[ev.CampaignID] = true
		case strings.HasPrefix(ev.RouteKind, "agent_trap_"):
			campHasAgentTrap[ev.CampaignID] = true
		}
	}

	scoByID := make(map[string]STIXObject)
	var campObjects []STIXObject

	for _, camp := range campaigns {
		ipSet := make(map[string]stixIP)
		addIP := func(raw string) {
			objType, canonical, ok := classifySTIXIP(raw)
			if !ok {
				return
			}
			// OASIS STIX 2.1 §2.9 canonical SCO seed: {"value":"<ip>"}
			scoID := STIXID(objType, fmt.Sprintf(`{"value":%q}`, canonical))
			ipSet[scoID] = stixIP{
				objType: objType,
				value:   canonical,
				id:      scoID,
			}
			if _, exists := scoByID[scoID]; !exists {
				scoByID[scoID] = STIXObject{
					Type:        objType,
					SpecVersion: "2.1",
					ID:          scoID,
					Value:       canonical,
				}
			}
		}

		for _, w := range camp.Workers {
			addIP(w.IP)
		}
		for _, ip := range campExtraIPs[camp.ID] {
			addIP(ip)
		}

		if len(ipSet) == 0 {
			continue
		}

		campIPs := make([]stixIP, 0, len(ipSet))
		for _, item := range ipSet {
			campIPs = append(campIPs, item)
		}
		slices.SortFunc(campIPs, func(a, b stixIP) int {
			if cmp := strings.Compare(a.objType, b.objType); cmp != 0 {
				return cmp
			}
			return strings.Compare(a.value, b.value)
		})

		objectRefs := make([]string, len(campIPs))
		clauses := make([]string, len(campIPs))
		for i, item := range campIPs {
			objectRefs[i] = item.id
			clauses[i] = fmt.Sprintf("%s:value = '%s'", item.objType, item.value)
		}
		pattern := "[" + strings.Join(clauses, " OR ") + "]"

		startTime := camp.Start
		if startTime.IsZero() {
			startTime = baseTime
		}
		lastTime := camp.Last
		if lastTime.IsZero() || lastTime.Before(startTime) {
			lastTime = startTime
		}
		createdTS := formatSTIXTime(startTime)
		modifiedTS := formatSTIXTime(lastTime)

		indID := STIXID("indicator", "indicator|"+profile+"|"+camp.ID)
		obsID := STIXID("observed-data", "observed-data|"+profile+"|"+camp.ID)
		relBasedOnID := STIXID("relationship", "relationship|based-on|"+indID+"|"+obsID)
		relIndicatesID := STIXID("relationship", "relationship|indicates|"+indID+"|"+infraID)

		maxSev := campMaxSev[camp.ID]
		confidence := stixConfidence(camp, maxSev)
		indTypes := stixIndicatorTypes(camp, maxSev)
		hasAIGateway := campHasAIGateway[camp.ID]
		hasWS := campHasWS[camp.ID]
		hasMySQL := campHasMySQL[camp.ID]
		hasContainerAPI := campHasContainerAPI[camp.ID]
		hasLDAP := campHasLDAP[camp.ID]
		hasMemcached := campHasMemcached[camp.ID]
		hasVault := campHasVault[camp.ID]
		hasConsul := campHasConsul[camp.ID]
		hasEtcd := campHasEtcd[camp.ID]
		hasAMQP := campHasAMQP[camp.ID]
		hasSearch := campHasSearch[camp.ID]
		hasGRPC := campHasGRPC[camp.ID]
		hasMQTT := campHasMQTT[camp.ID]
		hasAgentTrap := campHasAgentTrap[camp.ID]
		hasSOCKS := campHasSOCKS[camp.ID]
		hasMongo := campHasMongo[camp.ID]
		hasKafka := campHasKafka[camp.ID]
		hasNATS := campHasNATS[camp.ID]
		hasRegistry := campHasRegistry[camp.ID]
		hasModbus := campHasModbus[camp.ID]
		hasCanary := false
		for _, tok := range camp.Tokens {
			if tok.Channel == "ai_gateway" {
				hasAIGateway = true
			}
			if tok.Channel == "websocket" {
				hasWS = true
			}
			if tok.Channel == "mysql" {
				hasMySQL = true
			}
			if tok.Channel == "container_api" {
				hasContainerAPI = true
			}
			if tok.Channel == "ldap" {
				hasLDAP = true
			}
			if tok.Channel == "memcached" {
				hasMemcached = true
			}
			if tok.Channel == "vault" {
				hasVault = true
			}
			if tok.Channel == "consul" {
				hasConsul = true
			}
			if tok.Channel == "etcd" {
				hasEtcd = true
			}
			if tok.Channel == "amqp" {
				hasAMQP = true
			}
			if tok.Channel == "search" {
				hasSearch = true
			}
			if tok.Channel == "canary" {
				hasCanary = true
			}
			if tok.Channel == "grpc" {
				hasGRPC = true
			}
			if tok.Channel == "mqtt" {
				hasMQTT = true
			}
			if tok.Channel == "agent_trap" {
				hasAgentTrap = true
			}
			if tok.Channel == "socks5" {
				hasSOCKS = true
			}
			if tok.Channel == "mongodb" {
				hasMongo = true
			}
			if tok.Channel == "kafka" {
				hasKafka = true
			}
			if tok.Channel == "nats" {
				hasNATS = true
			}
			if tok.Channel == "registry" {
				hasRegistry = true
			}
			if tok.Channel == "modbus" {
				hasModbus = true
			}
		}
		labels := stixCampaignLabels(camp, campRules[camp.ID], campHasSSH[camp.ID], campHasRedis[camp.ID], campHasPG[camp.ID], campHasDNS[camp.ID], campHasSMTP[camp.ID], hasAIGateway, hasWS, hasMySQL, hasContainerAPI, hasLDAP, hasMemcached, hasVault, hasConsul, hasEtcd, hasAMQP, hasSearch, hasCanary, hasGRPC, hasMQTT, hasAgentTrap, hasSOCKS, hasMongo, hasKafka, hasNATS, hasRegistry, hasModbus)

		ja4Set := make(map[string]bool, len(camp.JA4s)+len(campJA4s[camp.ID]))
		for _, j := range camp.JA4s {
			if j != "" {
				ja4Set[j] = true
			}
		}
		for j := range campJA4s[camp.ID] {
			if j != "" {
				ja4Set[j] = true
			}
		}
		var ja4s []string
		if len(ja4Set) > 0 {
			ja4s = make([]string, 0, len(ja4Set))
			for j := range ja4Set {
				ja4s = append(ja4s, j)
			}
			slices.Sort(ja4s)
		}

		numObserved := camp.Steps
		if numObserved < 1 {
			numObserved = 1
		}

		indObj := STIXObject{
			Type:           "indicator",
			SpecVersion:    "2.1",
			ID:             indID,
			Created:        createdTS,
			Modified:       modifiedTS,
			CreatedByRef:   identityID,
			Name:           fmt.Sprintf("Ouroboros Campaign %s", camp.ID),
			Description:    fmt.Sprintf("Active-defense campaign %s (%s): %d workers, %d steps, depth %d, %d correlations, %d tokens redeemed, %d mutations, %d probes", camp.ID, camp.State, camp.WorkerCount, camp.Steps, camp.Depth, camp.Correlations, camp.TokensRedeemed, camp.Mutations, camp.Probes),
			IndicatorTypes: indTypes,
			Pattern:        pattern,
			PatternType:    "stix",
			ValidFrom:      createdTS,
			Confidence:     confidence,
			Labels:         labels,
			XOuroborosJA4:  ja4s,
		}

		obsObj := STIXObject{
			Type:           "observed-data",
			SpecVersion:    "2.1",
			ID:             obsID,
			Created:        createdTS,
			Modified:       modifiedTS,
			CreatedByRef:   identityID,
			FirstObserved:  createdTS,
			LastObserved:   modifiedTS,
			NumberObserved: numObserved,
			ObjectRefs:     objectRefs,
		}

		relBasedOn := STIXObject{
			Type:             "relationship",
			SpecVersion:      "2.1",
			ID:               relBasedOnID,
			Created:          createdTS,
			Modified:         modifiedTS,
			CreatedByRef:     identityID,
			RelationshipType: "based-on",
			SourceRef:        indID,
			TargetRef:        obsID,
		}

		relIndicates := STIXObject{
			Type:             "relationship",
			SpecVersion:      "2.1",
			ID:               relIndicatesID,
			Created:          createdTS,
			Modified:         modifiedTS,
			CreatedByRef:     identityID,
			RelationshipType: "indicates",
			SourceRef:        indID,
			TargetRef:        infraID,
		}

		campObjects = append(campObjects, indObj, obsObj, relBasedOn, relIndicates)
	}

	scos := make([]STIXObject, 0, len(scoByID))
	for _, sco := range scoByID {
		scos = append(scos, sco)
	}
	slices.SortFunc(scos, func(a, b STIXObject) int {
		return strings.Compare(a.ID, b.ID)
	})

	objects := make([]STIXObject, 0, 2+len(scos)+len(campObjects))
	objects = append(objects, identityObj, infraObj)
	objects = append(objects, scos...)
	objects = append(objects, campObjects...)

	objIDs := make([]string, len(objects))
	for i, obj := range objects {
		objIDs[i] = obj.ID
	}
	slices.Sort(objIDs)

	var seed strings.Builder
	seed.WriteString(snap.Profile)
	seed.WriteByte('|')
	seed.WriteString(snap.Domain)
	for _, id := range objIDs {
		seed.WriteByte('|')
		seed.WriteString(id)
	}

	return STIXBundle{
		Type:    "bundle",
		ID:      STIXID("bundle", seed.String()),
		Objects: objects,
	}
}

func formatSTIXTime(t time.Time) string {
	if t.IsZero() {
		t = time.Unix(0, 0).UTC()
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func classifySTIXIP(raw string) (objType string, canonical string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		if ap, err2 := netip.ParseAddrPort(raw); err2 == nil {
			addr = ap.Addr()
		} else {
			return "", "", false
		}
	}
	addr = addr.Unmap()
	if addr.Zone() != "" {
		addr = addr.WithZone("")
	}
	if addr.Is4() {
		return "ipv4-addr", addr.String(), true
	}
	if addr.Is6() {
		return "ipv6-addr", addr.String(), true
	}
	return "", "", false
}

func stixConfidence(camp CampaignSummary, maxSev string) int {
	switch {
	case camp.Correlations > 0 || camp.Cycles > 0 || maxSev == SeverityCritical:
		return 95
	case camp.Depth > 0 || camp.Mutations > 0 || maxSev == SeverityHigh:
		return 85
	case camp.TokensRedeemed > 0 || camp.Probes > 0 || maxSev == SeverityMedium:
		return 70
	default:
		return 50
	}
}

func stixIndicatorTypes(camp CampaignSummary, maxSev string) []string {
	if camp.Correlations > 0 || camp.Mutations > 0 || camp.Probes > 0 ||
		camp.TokensRedeemed > 0 || camp.Depth > 0 || severityRank(maxSev) >= 2 {
		return []string{"malicious-activity"}
	}
	return []string{"anomalous-activity"}
}

func stixCampaignLabels(camp CampaignSummary, rules map[string]bool, hasSSH, hasRedis, hasPG, hasDNS, hasSMTP, hasAIGateway, hasWS, hasMySQL, hasContainerAPI, hasLDAP, hasMemcached, hasVault, hasConsul, hasEtcd, hasAMQP, hasSearch, hasCanary, hasGRPC, hasMQTT, hasAgentTrap, hasSOCKS, hasMongo, hasKafka, hasNATS, hasRegistry, hasModbus bool) []string {
	labels := make([]string, 0, 28+len(rules))
	labels = append(labels, "campaign:"+camp.ID)
	if camp.State != "" {
		labels = append(labels, "state:"+camp.State)
	}
	if hasSSH {
		labels = append(labels, "ssh-decoy")
	}
	if hasRedis {
		labels = append(labels, "redis-decoy")
	}
	if hasPG {
		labels = append(labels, "pg-decoy")
	}
	if hasDNS {
		labels = append(labels, "dns-decoy")
	}
	if hasSMTP {
		labels = append(labels, "smtp-decoy")
	}
	if hasAIGateway {
		labels = append(labels, "ai-gateway-decoy")
	}
	if hasWS {
		labels = append(labels, "websocket-decoy")
	}
	if hasMySQL {
		labels = append(labels, "mysql-decoy")
	}
	if hasContainerAPI {
		labels = append(labels, "container-api-decoy")
	}
	if hasLDAP {
		labels = append(labels, "ldap-decoy")
	}
	if hasMemcached {
		labels = append(labels, "memcached-decoy")
	}
	if hasVault {
		labels = append(labels, "vault-decoy")
	}
	if hasConsul {
		labels = append(labels, "consul-decoy")
	}
	if hasEtcd {
		labels = append(labels, "etcd-decoy")
	}
	if hasAMQP {
		labels = append(labels, "amqp-decoy")
	}
	if hasSearch {
		labels = append(labels, "search-decoy")
	}
	if hasCanary {
		labels = append(labels, "canary-decoy")
	}
	if hasGRPC {
		labels = append(labels, "grpc-decoy")
	}
	if hasMQTT {
		labels = append(labels, "mqtt-decoy")
	}
	if hasAgentTrap {
		labels = append(labels, "agent-trap-decoy")
	}
	if hasSOCKS {
		labels = append(labels, "socks5-decoy")
	}
	if hasMongo {
		labels = append(labels, "mongodb-decoy")
	}
	if hasKafka {
		labels = append(labels, "kafka-decoy")
	}
	if hasNATS {
		labels = append(labels, "nats-decoy")
	}
	if hasRegistry {
		labels = append(labels, "registry-decoy")
	}
	if hasModbus {
		labels = append(labels, "modbus-decoy")
	}
	if len(rules) > 0 {
		sortedRules := make([]string, 0, len(rules))
		for r := range rules {
			sortedRules = append(sortedRules, r)
		}
		slices.Sort(sortedRules)
		labels = append(labels, sortedRules...)
	}
	return labels
}
