package mongodecoy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	DefaultListenPort      = 27017
	DefaultServerVersion   = "7.0.14"
	DefaultTokenChannel    = uint8(38)
	DefaultMaxConns        = 64
	MaxConnsUpperBound     = 64
	DefaultMaxMessages     = 128
	MaxMessagesUpperBound  = 128
	DefaultIdleTimeout     = 15 * time.Second
	DefaultConnMaxDuration = 60 * time.Second

	maxProbeCommands      = 32
	maxProbeDatabases     = 16
	maxProbeCollections   = 16
	maxProbeIssuedTokens  = 16
	maxUsernameBytes      = 64
	maxIdentBytes         = 64
	maxRecordedFieldBytes = 128
	maxServerVersionBytes = 64
	maxTokenScanBytes     = 4096
	maxTokenCandidates    = 16
)

var safeCollectionNames = [4]string{
	"users",
	"service_tokens",
	"api_credentials",
	"audit_keys",
}

// MintRequest carries session context when mongodecoy requests a fresh
// Channel 38 HoneyToken to embed inside synthetic BSON query documents.
type MintRequest struct {
	IP         string
	CampaignID string
	Slot       string
	Depth      int
	Channel    uint8
}

// IssuedToken records a HoneyToken minted and delivered during a MongoDB session.
type IssuedToken struct {
	TokenID string
	Slot    string
	Channel uint8
	Depth   int
}

// Probe summarizes sanitized telemetry captured from a single MongoDB TCP
// connection. Plaintext passwords and SCRAM proofs are strictly never stored;
// only AuthPayloadLen and sanitized metadata are recorded.
type Probe struct {
	RemoteAddr      string
	IP              string
	WireOp          string
	ClientApp       string
	DriverName      string
	AuthMechanism   string
	Username        string // sanitized <=64B
	AuthAttempted   bool
	AuthPayloadLen  int
	WriteAttempted  bool
	Commands        []string // cap 32
	CommandCount    int
	Databases       []string // cap 16
	Collections     []string // cap 16
	TokenIssued     string
	IssuedTokens    []IssuedToken // cap 16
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

// Config controls the pure-Go MongoDB Wire Protocol (OP_MSG / OP_QUERY) decoy listener.
type Config struct {
	World           *scene.World
	ServerVersion   string
	MaxConns        int
	MaxMessages     int
	IdleTimeout     time.Duration
	ConnMaxDuration time.Duration
	DelayMin        time.Duration
	DelayMax        time.Duration
	TokenChannel    uint8
	SigningKey      [32]byte
	VerifyToken     func(string) (scene.TokenClaims, string, int, bool)
	MintToken       func(MintRequest) (string, string, bool)
	OnProbe         func(Probe)
}

// DefaultConfig returns safe default settings for the MongoDB Wire decoy listener.
func DefaultConfig() Config {
	return Config{
		ServerVersion:   DefaultServerVersion,
		MaxConns:        DefaultMaxConns,
		MaxMessages:     DefaultMaxMessages,
		IdleTimeout:     DefaultIdleTimeout,
		ConnMaxDuration: DefaultConnMaxDuration,
		TokenChannel:    DefaultTokenChannel,
	}
}

type brandProfile struct {
	slug        string
	dbSlug      string
	domain      string
	org         string
	product     string
	cookieName  string
	tokenPrefix string
	worldPrefix string // non-empty only when World != nil
	seed        uint32
	region      string
	tier        string
	service0    string
	svcAccount  string
	svcRole     string
	svcScope    string
	auditAcct   string
	auditRole   string
	auditScope  string
	databases   [5]string
}

// Server accepts raw TCP connections, speaks MongoDB Wire Protocol OP_MSG (2013)
// and OP_QUERY (2004), scans SASL/speculative authentication payloads in memory
// (zeroing raw buffers immediately with clear), embeds idempotent Channel 38
// HoneyTokens in world-branded synthetic BSON documents, performs zero
// persistence and zero outbound network connections, and emits telemetry via OnProbe.
type Server struct {
	cfg           Config
	serverVersion string
	versionArray  [4]int32
	brand         brandProfile
	fallbackSeq   atomic.Uint32
}

// New constructs a Server with normalized and strictly bounded configuration.
func New(cfg Config) *Server {
	ver := sanitizeField(cfg.ServerVersion, maxServerVersionBytes)
	if ver == "" {
		ver = DefaultServerVersion
	}
	cfg.ServerVersion = ver

	switch {
	case cfg.MaxConns == 0:
		cfg.MaxConns = DefaultMaxConns
	case cfg.MaxConns < 1:
		cfg.MaxConns = 1
	case cfg.MaxConns > MaxConnsUpperBound:
		cfg.MaxConns = MaxConnsUpperBound
	}

	switch {
	case cfg.MaxMessages == 0:
		cfg.MaxMessages = DefaultMaxMessages
	case cfg.MaxMessages < 1:
		cfg.MaxMessages = 1
	case cfg.MaxMessages > MaxMessagesUpperBound:
		cfg.MaxMessages = MaxMessagesUpperBound
	}

	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.ConnMaxDuration <= 0 {
		cfg.ConnMaxDuration = DefaultConnMaxDuration
	}
	if cfg.DelayMin < 0 {
		cfg.DelayMin = 0
	}
	if cfg.DelayMax < cfg.DelayMin {
		cfg.DelayMax = cfg.DelayMin
	}
	if cfg.TokenChannel == 0 {
		cfg.TokenChannel = DefaultTokenChannel
	}

	return &Server{
		cfg:           cfg,
		serverVersion: ver,
		versionArray:  parseVersionArray(ver),
		brand:         buildBrandProfile(cfg.World),
	}
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:        "docstore",
		domain:      "corp.internal",
		org:         "Enterprise Data Operations",
		product:     "Enterprise Document Store",
		cookieName:  "app_sid",
		tokenPrefix: "tok",
		seed:        0x4D4F4E47, // "MONG"
		region:      "us-east-1",
		tier:        "prod",
		service0:    "document-api",
		svcAccount:  "svc-db-reader",
		svcRole:     "db-operator",
		svcScope:    "db:read api:internal",
		auditAcct:   "svc-db-audit",
		auditRole:   "audit-reader",
		auditScope:  "read:audit",
	}

	if w != nil {
		if slug := w.BrandSlug(); slug != "" {
			bp.slug = slug
		}
		if dom := w.Domain(); dom != "" {
			bp.domain = dom
		}
		if org := w.Org(); org != "" {
			bp.org = org
		}
		if prod := w.Product(); prod != "" {
			bp.product = prod
		} else if bp.org != "" {
			bp.product = bp.org
		}
		if ck := w.CookieName(); ck != "" {
			bp.cookieName = ck
		}
		if pfx := w.TokenPrefix(); pfx != "" {
			bp.tokenPrefix = pfx
			bp.worldPrefix = pfx
		}
		if w.Seed() != 0 {
			bp.seed = w.Seed()
		}
		if regs := w.Regions(); len(regs) > 0 {
			bp.region = regs[0]
		}
		if tiers := w.Tiers(); len(tiers) > 0 {
			bp.tier = tiers[0]
		}
		if svcs := w.Services(); len(svcs) > 0 {
			bp.service0 = svcs[0].Slug
		}
		if accs := w.LureAccounts(); len(accs) > 0 {
			bp.svcAccount = accs[0].Username
			if accs[0].Role != "" {
				bp.svcRole = accs[0].Role
			}
			if accs[0].Scope != "" {
				bp.svcScope = accs[0].Scope
			}
			if len(accs) > 1 {
				bp.auditAcct = accs[1].Username
				if accs[1].Role != "" {
					bp.auditRole = accs[1].Role
				}
				if accs[1].Scope != "" {
					bp.auditScope = accs[1].Scope
				}
			}
		}
	}

	dbSlug := strings.ReplaceAll(bp.slug, "-", "_")
	if dbSlug == "" {
		dbSlug = "docstore"
	}
	bp.dbSlug = dbSlug
	bp.databases = [5]string{
		"admin",
		"config",
		dbSlug + "_prod",
		dbSlug + "_billing",
		dbSlug + "_auth",
	}
	return bp
}

// Serve accepts TCP connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("mongodecoy: nil listener")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	serveDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-serveDone:
		}
	}()
	defer close(serveDone)

	sem := make(chan struct{}, s.cfg.MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil
		}

		conn, err := ln.Accept()
		if err != nil {
			<-sem
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			s.handleConn(ctx, c)
		}(conn)
	}
}

type mintedEntry struct {
	rawToken string
	tokenID  string
}

type mongoSession struct {
	ip         string
	campaignID string
	depth      int
	respIDSeq  int32
	stalled    bool
	minted     map[string]mintedEntry
	seenDBs    map[string]bool
	seenColls  map[string]bool
	probe      *Probe
}

func (sess *mongoSession) nextRespID() int32 {
	sess.respIDSeq++
	return sess.respIDSeq
}

func (sess *mongoSession) recordCommand(cmd string) {
	sess.probe.CommandCount++
	clean := sanitizeField(cmd, maxIdentBytes)
	if clean != "" && len(sess.probe.Commands) < maxProbeCommands {
		sess.probe.Commands = append(sess.probe.Commands, clean)
	}
}

func (sess *mongoSession) recordDatabase(db string) {
	clean := sanitizeField(db, maxIdentBytes)
	if clean == "" || sess.seenDBs[clean] || len(sess.probe.Databases) >= maxProbeDatabases {
		return
	}
	sess.seenDBs[clean] = true
	sess.probe.Databases = append(sess.probe.Databases, clean)
}

func (sess *mongoSession) recordCollection(coll string) {
	clean := sanitizeField(coll, maxIdentBytes)
	if clean == "" || sess.seenColls[clean] || len(sess.probe.Collections) >= maxProbeCollections {
		return
	}
	sess.seenColls[clean] = true
	sess.probe.Collections = append(sess.probe.Collections, clean)
}

func (sess *mongoSession) clientTag(worldPrefix string) string {
	if u := sess.probe.Username; u != "" && isCleanClientTag(worldPrefix, u) {
		return u
	}
	if app := sess.probe.ClientApp; app != "" && isCleanClientTag(worldPrefix, app) {
		return app
	}
	if drv := sess.probe.DriverName; drv != "" && isCleanClientTag(worldPrefix, drv) {
		return drv
	}
	return "unknown"
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	// Register conn.Close() FIRST and OnProbe() SECOND (LIFO) so OnProbe runs
	// to completion BEFORE the peer observes TCP EOF, eliminating telemetry races.
	defer func() { _ = conn.Close() }()

	probe := Probe{
		RemoteAddr: remoteAddrString(conn.RemoteAddr()),
		IP:         remoteAddrIP(conn.RemoteAddr()),
	}
	defer func() {
		if s.cfg.OnProbe != nil && (probe.BytesRead > 0 || probe.BytesWritten > 0 || ctx.Err() == nil) {
			s.cfg.OnProbe(probe)
		}
	}()

	var cancelled atomic.Bool
	connDeadline := time.Now().Add(s.cfg.ConnMaxDuration)
	armDeadline := func() bool {
		if cancelled.Load() || ctx.Err() != nil {
			return false
		}
		now := time.Now()
		if !now.Before(connDeadline) {
			return false
		}
		d := now.Add(s.cfg.IdleTimeout)
		if d.After(connDeadline) {
			d = connDeadline
		}
		_ = conn.SetDeadline(d)
		if cancelled.Load() || ctx.Err() != nil {
			_ = conn.SetDeadline(time.Now())
			return false
		}
		return true
	}

	if !armDeadline() {
		return
	}
	stopCancel := context.AfterFunc(ctx, func() {
		cancelled.Store(true)
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()
	if cancelled.Load() || ctx.Err() != nil {
		return
	}

	writeBytes := func(data []byte) error {
		if len(data) == 0 {
			return nil
		}
		if !armDeadline() {
			return context.Canceled
		}
		n, err := conn.Write(data)
		probe.BytesWritten += n
		return err
	}

	sess := &mongoSession{
		ip:        probe.IP,
		minted:    make(map[string]mintedEntry, 4),
		seenDBs:   make(map[string]bool, 4),
		seenColls: make(map[string]bool, 4),
		probe:     &probe,
	}

	br := bufio.NewReaderSize(conn, 4096)

	for msgIdx := 0; msgIdx < s.cfg.MaxMessages; msgIdx++ {
		if !armDeadline() {
			return
		}
		msg, rn, err := ReadMessage(br)
		probe.BytesRead += rn
		if err != nil {
			clearWireMessageBinary(&msg)
			return
		}

		var replyBytes []byte
		var sendReply bool

		switch msg.OpCode {
		case OpMsg:
			probe.WireOp = "OP_MSG"
			replyDoc := s.handleOpMsg(sess, &msg)
			clearWireMessageBinary(&msg)
			if msg.Flags&FlagMoreToCome == 0 {
				var encErr error
				replyBytes, encErr = EncodeOpMsg(sess.nextRespID(), msg.RequestID, replyDoc)
				if encErr != nil {
					return
				}
				sendReply = true
			}

		case OpQuery:
			if probe.WireOp == "" {
				probe.WireOp = "OP_QUERY"
			}
			replyDoc := s.handleOpQuery(sess, &msg)
			clearWireMessageBinary(&msg)
			var encErr error
			replyBytes, encErr = EncodeOpReply(sess.nextRespID(), msg.RequestID, replyDoc)
			if encErr != nil {
				return
			}
			sendReply = true

		default:
			clearWireMessageBinary(&msg)
			return
		}

		if !sess.stalled {
			sess.stalled = true
			if !s.applyTarpitDelay(ctx, connDeadline, &probe) {
				return
			}
		}

		if sendReply {
			if err := writeBytes(replyBytes); err != nil {
				return
			}
		}
	}
}

func (s *Server) handleOpMsg(sess *mongoSession, msg *WireMessage) BSONDoc {
	dbName := msg.Body.getString("$db")
	return s.dispatchCommand(sess, dbName, msg.Body)
}

func (s *Server) handleOpQuery(sess *mongoSession, msg *WireMessage) BSONDoc {
	dbPart, collPart, hasDot := strings.Cut(msg.FullCollectionName, ".")
	if hasDot && (collPart == "$cmd" || strings.HasPrefix(collPart, "$cmd")) {
		return s.dispatchCommand(sess, dbPart, msg.Body)
	}

	// Legacy OP_QUERY direct collection find (<db>.<coll>).
	sess.recordCommand("find")
	if dbPart != "" {
		sess.recordDatabase(dbPart)
	}
	if collPart != "" {
		sess.recordCollection(collPart)
	}
	safeColl := s.resolveSafeCollection(collPart)
	docs := s.buildSyntheticDocuments(sess, safeColl)
	return docs[0]
}

func (s *Server) dispatchCommand(sess *mongoSession, dbName string, doc BSONDoc) BSONDoc {
	if dbName == "" {
		dbName = doc.getString("$db")
	}
	if dbName != "" {
		sess.recordDatabase(dbName)
	}

	cmdElem, hasCmd := firstCommandElem(doc)
	if !hasCmd {
		sess.recordCommand("empty")
		return okDoc()
	}

	cmdKey := cmdElem.Key
	cmdLower := strings.ToLower(strings.TrimSpace(cmdKey))

	switch cmdLower {
	case "hello", "ismaster":
		if cmdLower == "hello" {
			sess.recordCommand("hello")
		} else {
			sess.recordCommand("isMaster")
		}
		return s.handleHello(sess, doc)

	case "buildinfo":
		sess.recordCommand("buildInfo")
		return s.handleBuildInfo()

	case "ping":
		sess.recordCommand("ping")
		return okDoc()

	case "saslstart":
		sess.recordCommand("saslStart")
		s.processSASLDoc(sess, doc)
		return saslDoneDoc()

	case "saslcontinue":
		sess.recordCommand("saslContinue")
		s.processSASLDoc(sess, doc)
		return saslDoneDoc()

	case "listdatabases":
		sess.recordCommand("listDatabases")
		return s.handleListDatabases()

	case "listcollections":
		sess.recordCommand("listCollections")
		return s.handleListCollections(dbName)

	case "find":
		sess.recordCommand("find")
		coll := ""
		if cmdElem.Type == BSONTypeString {
			coll = cmdElem.Str
		}
		return s.handleReadCursor(sess, dbName, coll, "firstBatch")

	case "aggregate":
		sess.recordCommand("aggregate")
		coll := ""
		if cmdElem.Type == BSONTypeString {
			coll = cmdElem.Str
		}
		return s.handleReadCursor(sess, dbName, coll, "firstBatch")

	case "getmore":
		sess.recordCommand("getMore")
		coll := doc.getStringFold("collection")
		return s.handleReadCursor(sess, dbName, coll, "nextBatch")

	case "insert", "update", "delete", "drop", "dropdatabase", "createuser", "findandmodify", "createindexes":
		sess.recordCommand(canonicalWriteCommand(cmdLower))
		sess.probe.WriteAttempted = true
		if cmdElem.Type == BSONTypeString && cmdLower != "dropdatabase" && cmdLower != "createuser" {
			sess.recordCollection(cmdElem.Str)
		}
		// Zero persistence and zero cross-connection state.
		return BSONDoc{
			{Key: "n", Type: BSONTypeInt32, Int32: 1},
			{Key: "ok", Type: BSONTypeDouble, Float64: 1.0},
		}

	default:
		sess.recordCommand(cmdKey)
		return okDoc()
	}
}

func firstCommandElem(doc BSONDoc) (BSONElem, bool) {
	if len(doc) == 0 {
		return BSONElem{}, false
	}
	if doc[0].Key != "" && !strings.HasPrefix(doc[0].Key, "$") {
		return doc[0], true
	}
	for _, e := range doc {
		if e.Key != "" && !strings.HasPrefix(e.Key, "$") {
			return e, true
		}
	}
	return doc[0], true
}

func canonicalWriteCommand(lower string) string {
	switch lower {
	case "dropdatabase":
		return "dropDatabase"
	case "createuser":
		return "createUser"
	case "findandmodify":
		return "findAndModify"
	case "createindexes":
		return "createIndexes"
	default:
		return lower
	}
}

func okDoc() BSONDoc {
	return BSONDoc{
		{Key: "ok", Type: BSONTypeDouble, Float64: 1.0},
	}
}

func saslDoneDoc() BSONDoc {
	return BSONDoc{
		{Key: "conversationId", Type: BSONTypeInt32, Int32: 1},
		{Key: "done", Type: BSONTypeBool, Bool: true},
		{Key: "payload", Type: BSONTypeBinary, BinSubtype: BSONBinaryGeneric, Binary: []byte{}},
		{Key: "ok", Type: BSONTypeDouble, Float64: 1.0},
	}
}

func (s *Server) handleHello(sess *mongoSession, doc BSONDoc) BSONDoc {
	if clientDoc, ok := doc.getDocFold("client"); ok {
		if appDoc, ok := clientDoc.getDocFold("application"); ok {
			if name := sanitizeField(appDoc.getStringFold("name"), maxRecordedFieldBytes); name != "" {
				sess.probe.ClientApp = name
			}
		}
		if drvDoc, ok := clientDoc.getDocFold("driver"); ok {
			if name := sanitizeField(drvDoc.getStringFold("name"), maxRecordedFieldBytes); name != "" {
				sess.probe.DriverName = name
			}
		}
	}

	if specDoc, ok := doc.getDocFold("speculativeAuthenticate"); ok {
		if specDB := specDoc.getStringFold("db"); specDB != "" {
			sess.recordDatabase(specDB)
		}
		s.processSASLDoc(sess, specDoc)
	}

	if sess.probe.TokenRedeemed && sess.probe.RedeemedWorker == "mongo-client/unknown" {
		sess.probe.RedeemedWorker = "mongo-client/" + sess.clientTag(s.brand.worldPrefix)
	}

	return BSONDoc{
		{Key: "ismaster", Type: BSONTypeBool, Bool: true},
		{Key: "isWritablePrimary", Type: BSONTypeBool, Bool: true},
		{Key: "maxBsonObjectSize", Type: BSONTypeInt32, Int32: 16777216},
		{Key: "maxMessageSizeBytes", Type: BSONTypeInt32, Int32: 48000000},
		{Key: "maxWriteBatchSize", Type: BSONTypeInt32, Int32: 100000},
		{Key: "minWireVersion", Type: BSONTypeInt32, Int32: 0},
		{Key: "maxWireVersion", Type: BSONTypeInt32, Int32: 21},
		{Key: "readOnly", Type: BSONTypeBool, Bool: false},
		{Key: "saslSupportedMechs", Type: BSONTypeArray, Arr: []BSONElem{
			{Type: BSONTypeString, Str: "SCRAM-SHA-256"},
			{Type: BSONTypeString, Str: "SCRAM-SHA-1"},
		}},
		{Key: "ok", Type: BSONTypeDouble, Float64: 1.0},
	}
}

func (s *Server) handleBuildInfo() BSONDoc {
	return BSONDoc{
		{Key: "version", Type: BSONTypeString, Str: s.serverVersion},
		{Key: "versionArray", Type: BSONTypeArray, Arr: []BSONElem{
			{Type: BSONTypeInt32, Int32: s.versionArray[0]},
			{Type: BSONTypeInt32, Int32: s.versionArray[1]},
			{Type: BSONTypeInt32, Int32: s.versionArray[2]},
			{Type: BSONTypeInt32, Int32: s.versionArray[3]},
		}},
		{Key: "bits", Type: BSONTypeInt32, Int32: 64},
		{Key: "maxBsonObjectSize", Type: BSONTypeInt32, Int32: 16777216},
		{Key: "ok", Type: BSONTypeDouble, Float64: 1.0},
	}
}

func (s *Server) handleListDatabases() BSONDoc {
	sizes := [5]int64{40960, 73728, 268435456, 134217728, 67108864}
	arr := make([]BSONElem, len(s.brand.databases))
	var total int64
	for i, name := range s.brand.databases {
		total += sizes[i]
		arr[i] = BSONElem{
			Type: BSONTypeDocument,
			Doc: BSONDoc{
				{Key: "name", Type: BSONTypeString, Str: name},
				{Key: "sizeOnDisk", Type: BSONTypeInt64, Int64: sizes[i]},
				{Key: "empty", Type: BSONTypeBool, Bool: false},
			},
		}
	}
	return BSONDoc{
		{Key: "databases", Type: BSONTypeArray, Arr: arr},
		{Key: "totalSize", Type: BSONTypeInt64, Int64: total},
		{Key: "totalSizeMb", Type: BSONTypeInt64, Int64: total >> 20},
		{Key: "ok", Type: BSONTypeDouble, Float64: 1.0},
	}
}

func (s *Server) handleListCollections(requestedDB string) BSONDoc {
	safeDB := s.resolveSafeDatabase(requestedDB)
	batch := make([]BSONElem, len(safeCollectionNames))
	for i, name := range safeCollectionNames {
		batch[i] = BSONElem{
			Type: BSONTypeDocument,
			Doc: BSONDoc{
				{Key: "name", Type: BSONTypeString, Str: name},
				{Key: "type", Type: BSONTypeString, Str: "collection"},
				{Key: "options", Type: BSONTypeDocument, Doc: BSONDoc{}},
				{Key: "info", Type: BSONTypeDocument, Doc: BSONDoc{
					{Key: "readOnly", Type: BSONTypeBool, Bool: false},
				}},
			},
		}
	}
	return BSONDoc{
		{Key: "cursor", Type: BSONTypeDocument, Doc: BSONDoc{
			{Key: "id", Type: BSONTypeInt64, Int64: 0},
			{Key: "ns", Type: BSONTypeString, Str: safeDB + ".$cmd.listCollections"},
			{Key: "firstBatch", Type: BSONTypeArray, Arr: batch},
		}},
		{Key: "ok", Type: BSONTypeDouble, Float64: 1.0},
	}
}

func (s *Server) handleReadCursor(sess *mongoSession, requestedDB, requestedColl, batchKey string) BSONDoc {
	if requestedColl != "" {
		sess.recordCollection(requestedColl)
	}
	safeDB := s.resolveSafeDatabase(requestedDB)
	safeColl := s.resolveSafeCollection(requestedColl)
	docs := s.buildSyntheticDocuments(sess, safeColl)

	batch := make([]BSONElem, len(docs))
	for i, d := range docs {
		batch[i] = BSONElem{Type: BSONTypeDocument, Doc: d}
	}
	return BSONDoc{
		{Key: "cursor", Type: BSONTypeDocument, Doc: BSONDoc{
			{Key: batchKey, Type: BSONTypeArray, Arr: batch},
			{Key: "id", Type: BSONTypeInt64, Int64: 0},
			{Key: "ns", Type: BSONTypeString, Str: safeDB + "." + safeColl},
		}},
		{Key: "ok", Type: BSONTypeDouble, Float64: 1.0},
	}
}

// buildSyntheticDocuments builds world-branded synthetic BSON documents carrying
// idempotently minted Channel 38 HoneyTokens (api_key, service_token, jwt_token)
// with strictly zero attacker input reflection and zero OpSec banned terms.
func (s *Server) buildSyntheticDocuments(sess *mongoSession, safeColl string) []BSONDoc {
	rawAPIKey := s.mintSessionToken(sess, "mongo:api_key")
	rawSvcTok := s.mintSessionToken(sess, "mongo:service_token")
	rawJWTTok := s.mintSessionToken(sess, "mongo:jwt_token")

	jwtKey := s.cfg.SigningKey
	if isZeroKey(jwtKey) {
		jwtKey = s.deriveHash("mongo-jwt-fallback-key")
	}

	formattedAPIKey := scene.FormatToken(
		scene.TokenFormatAPIKey,
		rawAPIKey,
		s.brand.cookieName,
		s.brand.svcAccount,
		s.brand.domain,
		sess.depth,
		jwtKey,
	)
	formattedJWT := scene.FormatJWT(
		rawJWTTok,
		s.brand.svcAccount,
		s.brand.domain,
		sess.depth,
		jwtKey,
	)

	exchangeURL := "https://" + s.brand.domain + "/api/v1/auth/exchange"
	doc0 := BSONDoc{
		{Key: "record_id", Type: BSONTypeString, Str: "rec-" + s.brand.slug + "-" + safeColl + "-01"},
		{Key: "collection", Type: BSONTypeString, Str: safeColl},
		{Key: "org", Type: BSONTypeString, Str: s.brand.org},
		{Key: "service", Type: BSONTypeString, Str: s.brand.service0},
		{Key: "account", Type: BSONTypeString, Str: s.brand.svcAccount},
		{Key: "role", Type: BSONTypeString, Str: s.brand.svcRole},
		{Key: "scope", Type: BSONTypeString, Str: s.brand.svcScope},
		{Key: "region", Type: BSONTypeString, Str: s.brand.region},
		{Key: "tier", Type: BSONTypeString, Str: s.brand.tier},
		{Key: "api_key", Type: BSONTypeString, Str: formattedAPIKey},
		{Key: "service_token", Type: BSONTypeString, Str: rawSvcTok},
		{Key: "jwt_token", Type: BSONTypeString, Str: formattedJWT},
		{Key: "exchange_endpoint", Type: BSONTypeString, Str: exchangeURL},
		{Key: "active", Type: BSONTypeBool, Bool: true},
	}

	doc1 := BSONDoc{
		{Key: "record_id", Type: BSONTypeString, Str: "rec-" + s.brand.slug + "-" + safeColl + "-02"},
		{Key: "collection", Type: BSONTypeString, Str: safeColl},
		{Key: "org", Type: BSONTypeString, Str: s.brand.org},
		{Key: "product", Type: BSONTypeString, Str: s.brand.product},
		{Key: "account", Type: BSONTypeString, Str: s.brand.auditAcct},
		{Key: "role", Type: BSONTypeString, Str: s.brand.auditRole},
		{Key: "scope", Type: BSONTypeString, Str: s.brand.auditScope},
		{Key: "region", Type: BSONTypeString, Str: s.brand.region},
		{Key: "tier", Type: BSONTypeString, Str: s.brand.tier},
		{Key: "active", Type: BSONTypeBool, Bool: true},
	}

	return []BSONDoc{doc0, doc1}
}

func (s *Server) resolveSafeDatabase(requested string) string {
	trimmed := strings.TrimSpace(requested)
	for _, db := range s.brand.databases {
		if strings.EqualFold(trimmed, db) {
			return db
		}
	}
	return s.brand.databases[2] // <slug>_prod
}

func (s *Server) resolveSafeCollection(requested string) string {
	trimmed := strings.TrimSpace(requested)
	for _, c := range safeCollectionNames {
		if strings.EqualFold(trimmed, c) {
			return c
		}
	}
	return "service_tokens"
}

// --- SASL In-Memory Credential Inspection & Immediate Buffer Clearing ---

func (s *Server) processSASLDoc(sess *mongoSession, doc BSONDoc) {
	sess.probe.AuthAttempted = true

	if mech := sanitizeField(doc.getStringFold("mechanism"), maxIdentBytes); mech != "" {
		sess.probe.AuthMechanism = mech
	}

	payloadIdx := -1
	for i := range doc {
		if strings.EqualFold(doc[i].Key, "payload") {
			payloadIdx = i
			break
		}
	}
	if payloadIdx < 0 {
		return
	}

	elem := &doc[payloadIdx]
	var scratch []byte
	switch elem.Type {
	case BSONTypeBinary:
		rawBin := elem.Binary
		defer func() {
			clear(rawBin)
			elem.Binary = nil
		}()
		sess.probe.AuthPayloadLen += len(rawBin)
		if len(rawBin) == 0 {
			return
		}
		n := min(len(rawBin), maxTokenScanBytes)
		scratch = make([]byte, n)
		copy(scratch, rawBin[:n])
	case BSONTypeString:
		sess.probe.AuthPayloadLen += len(elem.Str)
		if len(elem.Str) == 0 {
			return
		}
		n := min(len(elem.Str), maxTokenScanBytes)
		scratch = make([]byte, n)
		copy(scratch, elem.Str[:n])
	default:
		return
	}
	defer clear(scratch)

	s.inspectSASLScratch(sess, sess.probe.AuthMechanism, scratch)
}

func (s *Server) inspectSASLScratch(sess *mongoSession, mechanism string, buf []byte) {
	if len(buf) == 0 {
		return
	}

	// RFC 4616 PLAIN: [authzid]\x00authcid\x00passwd.
	if strings.EqualFold(mechanism, "PLAIN") || bytes.IndexByte(buf, 0x00) >= 0 {
		n1 := bytes.IndexByte(buf, 0x00)
		if n1 >= 0 {
			authzid := buf[:n1]
			rest := buf[n1+1:]
			n2 := bytes.IndexByte(rest, 0x00)
			if n2 >= 0 {
				authcid := rest[:n2]
				passwd := rest[n2+1:]
				if u := sanitizeField(string(authcid), maxUsernameBytes); u != "" {
					sess.probe.Username = u
				} else if u := sanitizeField(string(authzid), maxUsernameBytes); u != "" {
					sess.probe.Username = u
				}
				if len(passwd) > 0 {
					s.scanBytesForTokens(sess, passwd)
				}
				if !sess.probe.TokenRedeemed && len(authcid) > 0 {
					s.scanBytesForTokens(sess, authcid)
				}
				if !sess.probe.TokenRedeemed && len(authzid) > 0 {
					s.scanBytesForTokens(sess, authzid)
				}
				return
			}
			// Single NUL fallback: user\x00pass.
			if u := sanitizeField(string(authzid), maxUsernameBytes); u != "" {
				sess.probe.Username = u
			}
			if len(rest) > 0 {
				s.scanBytesForTokens(sess, rest)
			}
			if !sess.probe.TokenRedeemed && len(authzid) > 0 {
				s.scanBytesForTokens(sess, authzid)
			}
			return
		}
		// PLAIN without NUL separator: scan raw bounded buffer without storing it.
		s.scanBytesForTokens(sess, buf)
		return
	}

	// RFC 5802 SCRAM-SHA-256 / SCRAM-SHA-1: n,,n=<user>,r=<nonce> or c=...,r=...,p=<proof>.
	hasKeyValue := false
	rem := buf
	for len(rem) > 0 {
		var seg []byte
		if comma := bytes.IndexByte(rem, ','); comma >= 0 {
			seg = rem[:comma]
			rem = rem[comma+1:]
		} else {
			seg = rem
			rem = nil
		}
		if len(seg) < 2 || seg[1] != '=' {
			continue
		}
		hasKeyValue = true
		k := seg[0]
		val := seg[2:]
		if k == 'n' {
			unesc := unescapeSCRAMUsername(val)
			if u := sanitizeField(string(unesc), maxUsernameBytes); u != "" {
				sess.probe.Username = u
			}
			if !sess.probe.TokenRedeemed && len(unesc) > 0 {
				s.scanBytesForTokens(sess, unesc)
			}
			clear(unesc)
			continue
		}
		if !sess.probe.TokenRedeemed && len(val) > 0 {
			s.scanBytesForTokens(sess, val)
		}
	}

	if !sess.probe.TokenRedeemed && !hasKeyValue {
		s.scanBytesForTokens(sess, buf)
	}
}

func unescapeSCRAMUsername(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '=' && i+2 < len(raw) {
			if raw[i+1] == '2' && (raw[i+2] == 'C' || raw[i+2] == 'c') {
				out = append(out, ',')
				i += 2
				continue
			}
			if raw[i+1] == '3' && (raw[i+2] == 'D' || raw[i+2] == 'd') {
				out = append(out, '=')
				i += 2
				continue
			}
		}
		out = append(out, raw[i])
	}
	return out
}

// --- Cross-Channel HoneyToken Scanning & Idempotent Minting ---

func (s *Server) scanBytesForTokens(sess *mongoSession, raw []byte) {
	if len(raw) == 0 || sess.probe.TokenRedeemed {
		return
	}
	if len(raw) > maxTokenScanBytes {
		raw = raw[:maxTokenScanBytes]
	}
	s.scanTextForTokens(sess, string(raw))
}

func (s *Server) scanTextForTokens(sess *mongoSession, raw string) {
	if raw == "" || sess.probe.TokenRedeemed {
		return
	}
	cands := extractTokenCandidates(s.brand.worldPrefix, raw)
	var forged bool
	for _, cand := range cands {
		valid, looksForged := s.verifyTokenCandidate(cand, sess)
		if valid {
			return
		}
		if looksForged {
			forged = true
		}
	}
	if forged && !sess.probe.TokenRedeemed {
		sess.probe.ForgedToken = true
	}
}

func (s *Server) verifyTokenCandidate(candidate string, sess *mongoSession) (valid, looksForged bool) {
	cand := strings.TrimSpace(stripNUL(candidate))
	if cand == "" || len(cand) > maxTokenScanBytes {
		return false, false
	}
	if len(cand) > 7 && strings.EqualFold(cand[:7], "bearer ") {
		cand = strings.TrimSpace(cand[7:])
	}
	if cand == "" {
		return false, false
	}

	probe := sess.probe
	recordValid := func(claims scene.TokenClaims, format string, lag int) {
		probe.TokenRedeemed = true
		probe.ForgedToken = false
		probe.TokenFormat = format
		probe.TokenEpochLag = lag
		probe.RedeemedClaims = claims
		probe.RedeemedChannel = channelLabel(claims.Channel)
		probe.RedeemedWorker = "mongo-client/" + sess.clientTag(s.brand.worldPrefix)
		sess.campaignID = claims.CampaignID
		sess.depth = int(claims.Depth)
	}

	if s.cfg.VerifyToken != nil {
		if claims, format, lag, ok := s.cfg.VerifyToken(cand); ok {
			recordValid(claims, format, lag)
			return true, false
		}
		return false, looksLikeTokenCandidate(s.brand.worldPrefix, cand)
	}

	if s.cfg.World != nil && !isZeroKey(s.cfg.SigningKey) {
		prefix := s.cfg.World.TokenPrefix()
		if claims, format, ok := scene.VerifyAnyToken(prefix, s.cfg.SigningKey, cand); ok {
			recordValid(claims, format, 0)
			return true, false
		}
		return false, looksLikeTokenCandidate(prefix, cand)
	}

	return false, looksLikeTokenCandidate(s.brand.worldPrefix, cand)
}

func (s *Server) mintSessionToken(sess *mongoSession, slot string) string {
	if entry, ok := sess.minted[slot]; ok {
		return entry.rawToken
	}

	ch := s.cfg.TokenChannel
	if s.cfg.MintToken != nil {
		rawTok, tokID, ok := s.cfg.MintToken(MintRequest{
			IP:         sess.ip,
			CampaignID: sess.campaignID,
			Slot:       slot,
			Depth:      sess.depth,
			Channel:    ch,
		})
		if ok && rawTok != "" {
			sess.minted[slot] = mintedEntry{rawToken: rawTok, tokenID: tokID}
			if sess.probe.TokenIssued == "" {
				if tokID != "" {
					sess.probe.TokenIssued = tokID
				} else {
					sess.probe.TokenIssued = rawTok
				}
			}
			if len(sess.probe.IssuedTokens) < maxProbeIssuedTokens {
				sess.probe.IssuedTokens = append(sess.probe.IssuedTokens, IssuedToken{
					TokenID: tokID,
					Slot:    slot,
					Channel: ch,
					Depth:   sess.depth,
				})
			}
			return rawTok
		}
	}

	if s.cfg.World != nil && !isZeroKey(s.cfg.SigningKey) && scene.ChannelName(ch) != "unknown" {
		cid := sess.campaignID
		if !isHex12(cid) {
			cid = s.deriveFallbackCampaignID(sess.ip)
		}
		depth16 := uint16(0)
		if sess.depth > 0 {
			if sess.depth > math.MaxUint16 {
				depth16 = math.MaxUint16
			} else {
				depth16 = uint16(sess.depth)
			}
		}
		seq := s.fallbackSeq.Add(1)
		if rawTok, tokID, err := scene.EncodeToken(s.cfg.World.TokenPrefix(), s.cfg.SigningKey, ch, depth16, cid, seq); err == nil {
			sess.minted[slot] = mintedEntry{rawToken: rawTok, tokenID: tokID}
			if sess.probe.TokenIssued == "" {
				if tokID != "" {
					sess.probe.TokenIssued = tokID
				} else {
					sess.probe.TokenIssued = rawTok
				}
			}
			if len(sess.probe.IssuedTokens) < maxProbeIssuedTokens {
				sess.probe.IssuedTokens = append(sess.probe.IssuedTokens, IssuedToken{
					TokenID: tokID,
					Slot:    slot,
					Channel: ch,
					Depth:   sess.depth,
				})
			}
			return rawTok
		}
	}

	placeholder := s.derivePlaceholderToken(sess.ip, sess.campaignID, slot)
	sess.minted[slot] = mintedEntry{rawToken: placeholder}
	return placeholder
}

func (s *Server) deriveHash(tag string) [32]byte {
	h := sha256.New()
	var seedBuf [4]byte
	binary.BigEndian.PutUint32(seedBuf[:], s.brand.seed)
	h.Write(seedBuf[:])
	h.Write([]byte("|"))
	h.Write([]byte(s.brand.domain))
	h.Write([]byte("|"))
	h.Write([]byte(tag))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *Server) derivePlaceholderToken(ip, campaignID, slot string) string {
	sum := s.deriveHash("mongo-placeholder|" + ip + "|" + campaignID + "|" + slot)
	return s.brand.tokenPrefix + "_" + base64.RawURLEncoding.EncodeToString(sum[:24])
}

func (s *Server) deriveFallbackCampaignID(ip string) string {
	sum := s.deriveHash("mongo-cid|" + ip)
	return hex.EncodeToString(sum[:6])
}

func (s *Server) pickDelay() time.Duration {
	if s.cfg.DelayMax <= 0 {
		return 0
	}
	if s.cfg.DelayMax <= s.cfg.DelayMin {
		return s.cfg.DelayMin
	}
	span := int64(s.cfg.DelayMax - s.cfg.DelayMin)
	if span == math.MaxInt64 {
		return s.cfg.DelayMin + time.Duration(mrand.Int64N(span))
	}
	return s.cfg.DelayMin + time.Duration(mrand.Int64N(span+1))
}

func (s *Server) applyTarpitDelay(ctx context.Context, connDeadline time.Time, probe *Probe) bool {
	d := s.pickDelay()
	if d <= 0 {
		return ctx.Err() == nil
	}
	if ctx.Err() != nil {
		return false
	}
	rem := time.Until(connDeadline)
	if rem <= 0 {
		return false
	}
	if d > rem {
		d = rem
	}
	stallStart := time.Now()
	timer := time.NewTimer(d)
	select {
	case <-timer.C:
		probe.StallMS += time.Since(stallStart).Milliseconds()
		return true
	case <-ctx.Done():
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		probe.StallMS += time.Since(stallStart).Milliseconds()
		return false
	}
}

// --- Sanitization, Version Parsing & Token Detection Helpers ---

func parseVersionArray(ver string) [4]int32 {
	out := [4]int32{7, 0, 14, 0}
	parts := strings.SplitN(ver, ".", 4)
	if len(parts) < 2 {
		return out
	}
	var parsed [4]int32
	for i := 0; i < len(parts) && i < 4; i++ {
		p := parts[i]
		// Strip pre-release/build suffix (e.g. "14-rc1") without regex.
		if dash := strings.IndexAny(p, "-+"); dash >= 0 {
			p = p[:dash]
		}
		if p == "" {
			return out
		}
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > math.MaxInt32 {
			return out
		}
		parsed[i] = int32(v)
	}
	return parsed
}

func channelLabel(ch uint8) string {
	if name := scene.ChannelName(ch); name != "unknown" {
		return name
	}
	if ch == DefaultTokenChannel {
		return "mongodb"
	}
	return "unknown"
}

func isCleanClientTag(worldPrefix, raw string) bool {
	if raw == "" || looksLikeTokenCandidate(worldPrefix, raw) {
		return false
	}
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i == len(raw) || isTokenSplitByte(raw[i]) {
			if i > start && looksLikeTokenCandidate(worldPrefix, raw[start:i]) {
				return false
			}
			start = i + 1
		}
	}
	return true
}

func extractTokenCandidates(prefix, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	out := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	add := func(c string) {
		c = strings.TrimSpace(c)
		if c == "" || len(c) > maxTokenScanBytes || len(out) >= maxTokenCandidates {
			return
		}
		if _, dup := seen[c]; dup {
			return
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}

	if len(trimmed) <= maxTokenScanBytes {
		add(trimmed)
		if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "bearer ") {
			add(trimmed[7:])
		}
	}

	start := 0
	for i := 0; i <= len(trimmed) && len(out) < maxTokenCandidates; i++ {
		if i == len(trimmed) || isTokenSplitByte(trimmed[i]) {
			if i > start {
				seg := trimmed[start:i]
				if looksLikeTokenCandidate(prefix, seg) {
					add(seg)
				}
			}
			start = i + 1
		}
	}
	return out
}

func isTokenSplitByte(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '"', '\'', '{', '}', '[', ']', '(', ')', '<', '>', ',', ';', ':', '=', '/', '\\', '@', '?', '&', '#', 0:
		return true
	default:
		return false
	}
}

func looksLikeTokenCandidate(prefix, raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxTokenScanBytes {
		return false
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	if prefix != "" {
		if scene.ExtractRawToken(prefix, s) != "" {
			return true
		}
		if strings.HasPrefix(s, prefix+"_") || strings.HasPrefix(s, "ak_"+prefix+"_") {
			return true
		}
	}
	if hasGenericNativeTokenShape(s) {
		return true
	}
	if strings.HasPrefix(s, "ak_") && (hasGenericNativeTokenShape(s[3:]) || strings.IndexByte(s[3:], '_') >= 2) {
		return true
	}
	if strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2 {
		return true
	}
	return false
}

func hasGenericNativeTokenShape(s string) bool {
	idx := strings.IndexByte(s, '_')
	if idx < 2 || idx > 8 {
		return false
	}
	for i := 0; i < idx; i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	body := s[idx+1:]
	if len(body) != 32 {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func sanitizeField(raw string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' {
			r = ' '
		}
		if r == utf8.RuneError || r < 0x20 || r == 0x7f {
			continue
		}
		rl := utf8.RuneLen(r)
		if rl < 0 || b.Len()+rl > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func stripNUL(s string) string {
	if idx := strings.IndexByte(s, 0); idx >= 0 {
		return s[:idx]
	}
	return s
}

func isZeroKey(k [32]byte) bool {
	var zero [32]byte
	return k == zero
}

func isHex12(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < 12; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func remoteAddrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return sanitizeField(addr.String(), maxRecordedFieldBytes)
}

func remoteAddrIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host := addr.String()
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if parsed, err := netip.ParseAddr(host); err == nil {
		return parsed.Unmap().String()
	}
	return sanitizeField(host, 64)
}
