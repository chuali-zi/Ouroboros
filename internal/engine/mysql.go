package engine

import (
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// MySQLProbe carries sanitized MySQL Protocol v10 wire-protocol decoy session
// telemetry captured by internal/mysqldecoy.
type MySQLProbe struct {
	IP              string
	User            string
	Database        string
	AuthPlugin      string
	ClientName      string
	ProgramName     string
	ClientOS        string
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

// RecordMySQLProbe attributes a MySQL Protocol v10 wire-protocol decoy session
// to a campaign (TokenClaims > source IP > byWorker > new), records
// cross-protocol HoneyToken redemption & multi_worker_correlation (immediately
// promoting to L4/contain), registers MySQL-minted HoneyTokens
// (ChannelMySQL=24), updates CampaignMeter & TotalMySQLProbes, and fans out
// telemetry sinks and SSE verdicts outside locks.
func (s *Store) RecordMySQLProbe(probe MySQLProbe) (Outcome, error) {
	ip := Sanitize(probe.IP, 64)
	user := Sanitize(probe.User, 64)
	db := Sanitize(probe.Database, 64)
	authPlugin := Sanitize(probe.AuthPlugin, 64)
	clientName := Sanitize(probe.ClientName, 128)
	programName := Sanitize(probe.ProgramName, 128)
	clientOS := Sanitize(probe.ClientOS, 64)

	// Per-session _program_name / _client_name isolation ensures concurrent
	// clients sharing an IP (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	ua := "mysql-client"
	if programName != "" {
		ua = Sanitize("mysql-client/"+programName, MaxFieldBytes)
	} else if clientName != "" {
		ua = Sanitize("mysql-client/"+clientName, MaxFieldBytes)
	}

	queries := sanitizeList(probe.Queries, 32, MaxFieldBytes)
	sensTables := sanitizeList(probe.SensitiveTables, 16, 96)

	path := "/mysql"
	if len(sensTables) > 0 {
		path = "/mysql/query"
	} else if probe.AuthAttempted {
		path = "/mysql/auth"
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
	case programName != "":
		resourceID = programName
	}

	qCount := max(probe.QueryCount, len(queries))
	var sb strings.Builder
	if authPlugin != "" {
		fmt.Fprintf(&sb, "plugin=%s", authPlugin)
	} else {
		sb.WriteString("plugin=default")
	}
	if user != "" {
		fmt.Fprintf(&sb, " user=%s", user)
	}
	if db != "" {
		fmt.Fprintf(&sb, " db=%s", db)
	}
	if programName != "" {
		fmt.Fprintf(&sb, " program=%s", programName)
	} else if clientName != "" {
		fmt.Fprintf(&sb, " client=%s", clientName)
	}
	if clientOS != "" {
		fmt.Fprintf(&sb, " os=%s", clientOS)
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
	summary := fmt.Sprintf("捕获异常探测 [mysql_probe] %s (db=%s, queries=%d)", path, db, qCount)
	if len(sensTables) > 0 {
		dedupDetail = sensTables[0]
		extraAction = "mysql_sensitive_table"
		extraObject = sensTables[0]
		summary = fmt.Sprintf("捕获异常探测 [mysql_probe] %s (敏感表 %s, queries=%d)", path, sensTables[0], qCount)
	} else if probe.ForgedToken {
		dedupDetail = "forged"
		extraAction = "mysql_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [mysql_probe] %s (伪造凭据, user=%s)", path, user)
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
		method:        "MYSQL",
		path:          path,
		routeKind:     "mysql_decoy",
		probeCategory: "mysql_probe",
		protoLabel:    "MySQL",
		ownChannel:    scene.ChannelMySQL,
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
		protoKind:     protoMySQL,
	})
}
