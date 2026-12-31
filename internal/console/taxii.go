package console

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	// TAXIIMediaType is the official OASIS TAXII 2.1 HTTP media type.
	TAXIIMediaType = "application/taxii+json;version=2.1"

	// TAXIIDiscoveryPath is the read-only TAXII 2.1 Discovery endpoint.
	TAXIIDiscoveryPath = "/control/taxii2/"
	// TAXIIAPIRootPath is the read-only TAXII 2.1 API Root endpoint.
	TAXIIAPIRootPath = "/control/taxii2/api/"
	// TAXIICollectionsPath is the read-only TAXII 2.1 Collections endpoint.
	TAXIICollectionsPath = "/control/taxii2/api/collections/"

	// TAXIIVerdictsCollectionAlias is the read-only collection alias/title.
	TAXIIVerdictsCollectionAlias = "ouroboros-verdicts"

	// TAXIIMaxContentLength advertises the API Root max_content_length (10 MiB).
	TAXIIMaxContentLength int64 = 10485760

	DefaultTAXII2Limit = 100
	MinTAXII2Limit     = 1
	MaxTAXII2Limit     = 500
	MaxTAXII2Next      = 100000
	MaxTAXII2Types     = 8

	defaultTAXII2RateLimit     = 120
	defaultTAXII2RateWindow    = 10 * time.Second
	maxTAXII2QueryBytes        = 512
	maxTAXII2AcceptHeaderBytes = 2048
)

// TAXIIVerdictsCollectionID is the deterministic RFC 4122 UUIDv5 identifier
// for the read-only ouroboros-verdicts TAXII 2.1 collection.
var TAXIIVerdictsCollectionID = strings.TrimPrefix(
	engine.STIXID("collection", "taxii2:collection:ouroboros-verdicts"),
	"collection--",
)

// TAXIIDiscovery is the OASIS TAXII 2.1 Discovery Resource.
type TAXIIDiscovery struct {
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Default     string   `json:"default,omitempty"`
	APIRoots    []string `json:"api_roots,omitempty"`
}

// TAXIIAPIRoot is the OASIS TAXII 2.1 API Root Resource.
type TAXIIAPIRoot struct {
	Title            string   `json:"title"`
	Description      string   `json:"description,omitempty"`
	Versions         []string `json:"versions"`
	MaxContentLength int64    `json:"max_content_length"`
}

// TAXIICollection is the OASIS TAXII 2.1 Collection Resource.
type TAXIICollection struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Alias       string   `json:"alias,omitempty"`
	CanRead     bool     `json:"can_read"`
	CanWrite    bool     `json:"can_write"`
	MediaTypes  []string `json:"media_types,omitempty"`
}

// TAXIICollections is the OASIS TAXII 2.1 Collections Resource wrapper.
type TAXIICollections struct {
	Collections []TAXIICollection `json:"collections"`
}

// TAXIIEnvelope is the OASIS TAXII 2.1 Envelope Resource returned by /objects/.
type TAXIIEnvelope struct {
	More    bool                `json:"more"`
	Next    string              `json:"next,omitempty"`
	Objects []engine.STIXObject `json:"objects"`
}

// TAXIIError is the OASIS TAXII 2.1 standard Error Resource.
type TAXIIError struct {
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	ErrorCode   string `json:"error_code,omitempty"`
	HTTPStatus  string `json:"http_status,omitempty"`
}

// TAXII2ObjectsOptions configures deterministic filtering and pagination for
// GET /control/taxii2/api/collections/<id>/objects/.
type TAXII2ObjectsOptions struct {
	AddedAfter    time.Time
	HasAddedAfter bool
	Limit         int
	Next          int
	Types         []string
}

// TAXII2ObjectsResult holds a paginated TAXII 2.1 Envelope along with the
// X-TAXII-Date-Added-First / X-TAXII-Date-Added-Last header values for
// non-empty pages.
type TAXII2ObjectsResult struct {
	Envelope       TAXIIEnvelope
	DateAddedFirst string
	DateAddedLast  string
	TotalMatched   int
}

func defaultTAXIIDiscovery() TAXIIDiscovery {
	return TAXIIDiscovery{
		Title:       "Ouroboros TAXII 2.1 Threat Intelligence Server",
		Description: "Read-only OASIS TAXII 2.1 threat intelligence feed served by the Ouroboros loopback observer console.",
		Default:     TAXIIAPIRootPath,
		APIRoots:    []string{TAXIIAPIRootPath},
	}
}

func defaultTAXIIAPIRoot() TAXIIAPIRoot {
	return TAXIIAPIRoot{
		Title:            "Ouroboros Active-Defense API Root",
		Description:      "Read-only OASIS STIX 2.1 verdicts, campaigns, and observed IOCs API Root.",
		Versions:         []string{TAXIIMediaType},
		MaxContentLength: TAXIIMaxContentLength,
	}
}

func defaultTAXIIVerdictsCollection() TAXIICollection {
	return TAXIICollection{
		ID:          TAXIIVerdictsCollectionID,
		Title:       TAXIIVerdictsCollectionAlias,
		Description: "Read-only STIX 2.1 threat intelligence collection of Ouroboros active-defense verdicts, campaigns, and IOCs.",
		Alias:       TAXIIVerdictsCollectionAlias,
		CanRead:     true,
		CanWrite:    false,
		MediaTypes:  []string{engine.STIXMediaType},
	}
}

func isKnownTAXIICollectionID(id string) bool {
	return id == TAXIIVerdictsCollectionID || id == TAXIIVerdictsCollectionAlias
}

// isTAXII2ObjectsPath performs a strictly syntactic check for
// /control/taxii2/api/collections/<non-empty-no-slash>/objects/ without
// checking whether the collection exists, preventing unauthenticated
// collection-existence oracles via query-allowance differences.
func isTAXII2ObjectsPath(p string) bool {
	const prefix = TAXIICollectionsPath
	const suffix = "/objects/"
	if !strings.HasPrefix(p, prefix) || !strings.HasSuffix(p, suffix) {
		return false
	}
	if len(p) <= len(prefix)+len(suffix) {
		return false
	}
	id := p[len(prefix) : len(p)-len(suffix)]
	return id != "" && !strings.Contains(id, "/")
}

func parseTAXII2CollectionDetailPath(p string) (string, bool) {
	const prefix = TAXIICollectionsPath
	if !strings.HasPrefix(p, prefix) || !strings.HasSuffix(p, "/") {
		return "", false
	}
	if len(p) <= len(prefix)+1 {
		return "", false
	}
	id := p[len(prefix) : len(p)-1]
	if id == "" || strings.Contains(id, "/") {
		return "", false
	}
	return id, true
}

func parseTAXII2ObjectsPath(p string) (string, bool) {
	if !isTAXII2ObjectsPath(p) {
		return "", false
	}
	const prefix = TAXIICollectionsPath
	const suffix = "/objects/"
	return p[len(prefix) : len(p)-len(suffix)], true
}

// parseTAXII2ObjectsQuery strictly validates raw query parameters for
// GET /control/taxii2/api/collections/<id>/objects/ without regular expressions.
// Allowed keys:
//   - added_after: RFC3339 or RFC3339Nano timestamp (strict dateAdded.After)
//   - limit:       canonical decimal integer 1..500 (default 100, no leading zeros)
//   - next:        canonical non-negative decimal integer 0..100000
//   - type:        single value or comma-separated list of <= 8 STIX types [a-z0-9-]{2,32}
//
// Rejects queries > 512 bytes, duplicate keys, unknown keys, empty segments,
// control characters, whitespace, semicolons, and unsupported percent escapes.
func parseTAXII2ObjectsQuery(rawQuery string) (TAXII2ObjectsOptions, error) {
	opts := TAXII2ObjectsOptions{
		Limit: DefaultTAXII2Limit,
	}
	if rawQuery == "" {
		return opts, nil
	}
	if len(rawQuery) > maxTAXII2QueryBytes {
		return TAXII2ObjectsOptions{}, errors.New("taxii2 query exceeds maximum length")
	}
	for i := 0; i < len(rawQuery); i++ {
		b := rawQuery[i]
		if b <= 0x20 || b >= 0x7f || b == ';' || b == '?' {
			return TAXII2ObjectsOptions{}, errors.New("taxii2 query contains disallowed character")
		}
	}

	parts := strings.Split(rawQuery, "&")
	if len(parts) > 4 {
		return TAXII2ObjectsOptions{}, errors.New("too many taxii2 query parameters")
	}

	var seenAddedAfter, seenLimit, seenNext, seenType bool
	for _, part := range parts {
		if part == "" {
			return TAXII2ObjectsOptions{}, errors.New("empty taxii2 query parameter segment")
		}
		key, val, ok := strings.Cut(part, "=")
		if !ok || key == "" || val == "" || strings.ContainsRune(val, '=') {
			return TAXII2ObjectsOptions{}, errors.New("malformed taxii2 query parameter")
		}
		switch key {
		case "added_after":
			if seenAddedAfter {
				return TAXII2ObjectsOptions{}, errors.New("duplicate added_after parameter")
			}
			ts, err := parseStrictTAXII2AddedAfter(val)
			if err != nil {
				return TAXII2ObjectsOptions{}, err
			}
			opts.AddedAfter = ts
			opts.HasAddedAfter = true
			seenAddedAfter = true
		case "limit":
			if seenLimit {
				return TAXII2ObjectsOptions{}, errors.New("duplicate limit parameter")
			}
			n, err := parseStrictTAXII2Limit(val)
			if err != nil {
				return TAXII2ObjectsOptions{}, err
			}
			opts.Limit = n
			seenLimit = true
		case "next":
			if seenNext {
				return TAXII2ObjectsOptions{}, errors.New("duplicate next parameter")
			}
			n, err := parseStrictTAXII2Next(val)
			if err != nil {
				return TAXII2ObjectsOptions{}, err
			}
			opts.Next = n
			seenNext = true
		case "type":
			if seenType {
				return TAXII2ObjectsOptions{}, errors.New("duplicate type parameter")
			}
			types, err := parseStrictTAXII2Types(val)
			if err != nil {
				return TAXII2ObjectsOptions{}, err
			}
			opts.Types = types
			seenType = true
		default:
			return TAXII2ObjectsOptions{}, errors.New("unknown taxii2 query parameter")
		}
	}
	return opts, nil
}

func parseStrictTAXII2AddedAfter(raw string) (time.Time, error) {
	if len(raw) < 20 || len(raw) > 54 {
		return time.Time{}, errors.New("invalid added_after length")
	}
	var sb strings.Builder
	sb.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '%' {
			if i+2 >= len(raw) {
				return time.Time{}, errors.New("truncated percent escape in added_after")
			}
			h1, h2 := raw[i+1], raw[i+2]
			switch {
			case h1 == '3' && (h2 == 'A' || h2 == 'a'):
				sb.WriteByte(':')
			case h1 == '2' && (h2 == 'B' || h2 == 'b'):
				sb.WriteByte('+')
			default:
				return time.Time{}, errors.New("disallowed percent escape in added_after")
			}
			i += 2
			continue
		}
		if !((c >= '0' && c <= '9') || c == '-' || c == ':' || c == 'T' || c == 'Z' || c == '.' || c == '+') {
			return time.Time{}, errors.New("disallowed character in added_after")
		}
		sb.WriteByte(c)
	}
	ts := sb.String()
	if !isStrictRFC3339Shape(ts) {
		return time.Time{}, errors.New("invalid RFC3339 shape in added_after")
	}
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return time.Time{}, errors.New("invalid RFC3339 timestamp in added_after")
	}
	utc := parsed.UTC()
	if utc.Year() < 0 || utc.Year() > 9999 {
		return time.Time{}, errors.New("added_after year out of RFC3339 bounds")
	}
	return utc, nil
}

func isStrictRFC3339Shape(s string) bool {
	if len(s) < 20 || len(s) > 35 {
		return false
	}
	if s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' {
		return false
	}
	for _, idx := range []int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if s[idx] < '0' || s[idx] > '9' {
			return false
		}
	}
	pos := 19
	if pos < len(s) && s[pos] == '.' {
		pos++
		fracStart := pos
		for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' {
			pos++
		}
		fracLen := pos - fracStart
		if fracLen < 1 || fracLen > 9 {
			return false
		}
	}
	if pos >= len(s) {
		return false
	}
	if s[pos] == 'Z' {
		return pos == len(s)-1
	}
	if s[pos] == '+' || s[pos] == '-' {
		if len(s)-pos != 6 || s[pos+3] != ':' {
			return false
		}
		for _, idx := range []int{pos + 1, pos + 2, pos + 4, pos + 5} {
			if s[idx] < '0' || s[idx] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func parseStrictTAXII2Limit(s string) (int, error) {
	if len(s) == 0 || len(s) > 3 || s[0] == '0' {
		return 0, errors.New("invalid limit parameter")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit limit parameter")
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < MinTAXII2Limit || n > MaxTAXII2Limit || strconv.Itoa(n) != s {
		return 0, errors.New("limit out of range")
	}
	return n, nil
}

func parseStrictTAXII2Next(s string) (int, error) {
	if len(s) == 0 || len(s) > 6 {
		return 0, errors.New("invalid next parameter")
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, errors.New("leading zero in next parameter")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit next parameter")
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > MaxTAXII2Next || strconv.Itoa(n) != s {
		return 0, errors.New("next out of range")
	}
	return n, nil
}

func parseStrictTAXII2Types(raw string) ([]string, error) {
	var sb strings.Builder
	sb.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '%' {
			if i+2 >= len(raw) {
				return nil, errors.New("truncated percent escape in type")
			}
			if raw[i+1] == '2' && (raw[i+2] == 'C' || raw[i+2] == 'c') {
				sb.WriteByte(',')
				i += 2
				continue
			}
			return nil, errors.New("disallowed percent escape in type")
		}
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == ',') {
			return nil, errors.New("disallowed character in type")
		}
		sb.WriteByte(c)
	}
	decoded := sb.String()
	parts := strings.Split(decoded, ",")
	if len(parts) == 0 || len(parts) > MaxTAXII2Types {
		return nil, errors.New("too many STIX types in type filter")
	}
	out := make([]string, 0, len(parts))
	for _, item := range parts {
		if !isValidSTIXTypeFilter(item) {
			return nil, errors.New("invalid STIX type in type filter")
		}
		out = append(out, item)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out, nil
}

func isValidSTIXTypeFilter(s string) bool {
	if len(s) < 2 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func clampTAXII2Limit(n int) int {
	if n <= 0 {
		return DefaultTAXII2Limit
	}
	if n < MinTAXII2Limit {
		return MinTAXII2Limit
	}
	if n > MaxTAXII2Limit {
		return MaxTAXII2Limit
	}
	return n
}

func clampTAXII2Next(n int) int {
	if n < 0 {
		return 0
	}
	if n > MaxTAXII2Next {
		return MaxTAXII2Next
	}
	return n
}

func taxii2ObjectsQueryHash(opts TAXII2ObjectsOptions) string {
	limit := clampTAXII2Limit(opts.Limit)
	next := clampTAXII2Next(opts.Next)
	addedAfter := ""
	if opts.HasAddedAfter {
		addedAfter = opts.AddedAfter.UTC().Format(time.RFC3339Nano)
	}
	var types []string
	if len(opts.Types) > 0 {
		types = append([]string(nil), opts.Types...)
		slices.Sort(types)
		types = slices.Compact(types)
	}
	payload := "added_after=" + addedAfter +
		"\x00limit=" + strconv.Itoa(limit) +
		"\x00next=" + strconv.Itoa(next) +
		"\x00type=" + strings.Join(types, ",")
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:8])
}

type taxiiStampedObject struct {
	obj       engine.STIXObject
	dateAdded time.Time
}

func taxiiObjectDateAdded(obj engine.STIXObject, baseTime time.Time) time.Time {
	if obj.Modified != "" {
		if t, err := time.Parse(time.RFC3339Nano, obj.Modified); err == nil {
			return t.UTC()
		}
	}
	if obj.Created != "" {
		if t, err := time.Parse(time.RFC3339Nano, obj.Created); err == nil {
			return t.UTC()
		}
	}
	return baseTime
}

func formatTAXII2Time(t time.Time) string {
	if t.IsZero() {
		t = time.Unix(0, 0).UTC()
	}
	return t.UTC().Format("2006-01-02T15:04:05.000000Z")
}

// BuildTAXII2ObjectsFromSnapshot projects an engine.Snapshot into a paginated,
// deterministically ordered OASIS TAXII 2.1 Envelope using engine.ExportSTIX21FromSnapshot.
func BuildTAXII2ObjectsFromSnapshot(snap engine.Snapshot, opts TAXII2ObjectsOptions) TAXII2ObjectsResult {
	bundle := engine.ExportSTIX21FromSnapshot(snap)

	baseTime := snap.Started
	if baseTime.IsZero() {
		baseTime = snap.At
	}
	if baseTime.IsZero() {
		baseTime = time.Unix(0, 0).UTC()
	} else {
		baseTime = baseTime.UTC().Truncate(time.Millisecond)
	}

	matched := make([]taxiiStampedObject, 0, len(bundle.Objects))
	for _, obj := range bundle.Objects {
		if len(opts.Types) > 0 && !slices.Contains(opts.Types, obj.Type) {
			continue
		}
		da := taxiiObjectDateAdded(obj, baseTime)
		if opts.HasAddedAfter && !da.After(opts.AddedAfter) {
			continue
		}
		matched = append(matched, taxiiStampedObject{
			obj:       obj,
			dateAdded: da,
		})
	}

	slices.SortFunc(matched, func(a, b taxiiStampedObject) int {
		if a.dateAdded.Before(b.dateAdded) {
			return -1
		}
		if a.dateAdded.After(b.dateAdded) {
			return 1
		}
		return strings.Compare(a.obj.ID, b.obj.ID)
	})

	limit := clampTAXII2Limit(opts.Limit)
	start := clampTAXII2Next(opts.Next)
	total := len(matched)

	if start >= total {
		return TAXII2ObjectsResult{
			Envelope: TAXIIEnvelope{
				More:    false,
				Objects: []engine.STIXObject{},
			},
			TotalMatched: total,
		}
	}

	end := start + limit
	more := false
	nextCursor := ""
	if end < total {
		if end <= MaxTAXII2Next {
			more = true
			nextCursor = strconv.Itoa(end)
		}
	} else {
		end = total
	}

	objs := make([]engine.STIXObject, end-start)
	for i := start; i < end; i++ {
		objs[i-start] = matched[i].obj
	}

	return TAXII2ObjectsResult{
		Envelope: TAXIIEnvelope{
			More:    more,
			Next:    nextCursor,
			Objects: objs,
		},
		DateAddedFirst: formatTAXII2Time(matched[start].dateAdded),
		DateAddedLast:  formatTAXII2Time(matched[end-1].dateAdded),
		TotalMatched:   total,
	}
}

// isAcceptableTAXII2 enforces OASIS TAXII 2.1 §3.2 Accept header negotiation
// without regular expressions. Allows absent/empty Accept, */*, application/*,
// application/json, application/taxii+json, and application/taxii+json;version=2.1
// (including multi-range headers where a matching entry has q > 0).
// Explicitly incompatible headers (e.g., text/xml, version=2.0, q=0) return false.
func isAcceptableTAXII2(h http.Header) bool {
	vals := h.Values("Accept")
	if len(vals) == 0 {
		return true
	}
	totalBytes := 0
	hasNonEmpty := false
	for _, v := range vals {
		totalBytes += len(v)
		if totalBytes > maxTAXII2AcceptHeaderBytes {
			return false
		}
		for i := 0; i < len(v); i++ {
			if (v[i] < 0x20 && v[i] != '\t') || v[i] >= 0x7f {
				return false
			}
		}
		if strings.TrimSpace(v) != "" {
			hasNonEmpty = true
		}
	}
	if !hasNonEmpty {
		return true
	}

	bestSpec := -1
	bestQ := -1
	for _, hdr := range vals {
		if strings.TrimSpace(hdr) == "" {
			continue
		}
		for _, rawRange := range strings.Split(hdr, ",") {
			spec, q, ok := matchTAXII2MediaRange(rawRange)
			if !ok {
				continue
			}
			if spec > bestSpec || (spec == bestSpec && q > bestQ) {
				bestSpec = spec
				bestQ = q
			}
		}
	}
	return bestSpec >= 0 && bestQ > 0
}

func matchTAXII2MediaRange(raw string) (int, int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return -1, 0, false
	}
	parts := strings.Split(raw, ";")
	mediaType := strings.ToLower(strings.TrimSpace(parts[0]))
	if mediaType == "" {
		return -1, 0, false
	}
	var baseSpec int
	switch mediaType {
	case "application/taxii+json":
		baseSpec = 3
	case "application/json":
		baseSpec = 2
	case "application/*":
		baseSpec = 1
	case "*/*":
		baseSpec = 0
	default:
		return -1, 0, false
	}

	qMilli := 1000
	seenQ := false
	seenVersion := false
	matchedVersion21 := false

	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if p == "" {
			return -1, 0, false
		}
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			return -1, 0, false
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		if k == "" || v == "" {
			return -1, 0, false
		}
		switch k {
		case "q":
			if seenQ {
				return -1, 0, false
			}
			qm, ok := parseAcceptQValue(v)
			if !ok {
				return -1, 0, false
			}
			qMilli = qm
			seenQ = true
		case "version":
			if seenVersion {
				return -1, 0, false
			}
			seenVersion = true
			if v != "2.1" {
				return -1, 0, false
			}
			matchedVersion21 = true
		}
	}
	if baseSpec == 3 && matchedVersion21 {
		baseSpec = 4
	}
	return baseSpec, qMilli, true
}

func parseAcceptQValue(s string) (int, bool) {
	if len(s) == 0 || len(s) > 5 {
		return 0, false
	}
	switch s[0] {
	case '0':
		if len(s) == 1 {
			return 0, true
		}
		if s[1] != '.' || len(s) == 2 {
			return 0, false
		}
		frac := s[2:]
		if len(frac) > 3 {
			return 0, false
		}
		val := 0
		mult := 100
		for i := 0; i < len(frac); i++ {
			if frac[i] < '0' || frac[i] > '9' {
				return 0, false
			}
			val += int(frac[i]-'0') * mult
			mult /= 10
		}
		return val, true
	case '1':
		if len(s) == 1 {
			return 1000, true
		}
		if s[1] != '.' || len(s) == 2 {
			return 0, false
		}
		frac := s[2:]
		if len(frac) > 3 {
			return 0, false
		}
		for i := 0; i < len(frac); i++ {
			if frac[i] != '0' {
				return 0, false
			}
		}
		return 1000, true
	default:
		return 0, false
	}
}

func writeTAXIIError(w http.ResponseWriter, status int, title, code, desc string) {
	w.Header().Set("Content-Type", TAXIIMediaType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(TAXIIError{
		Title:       title,
		Description: desc,
		ErrorCode:   code,
		HTTPStatus:  strconv.Itoa(status),
	})
}

func writeTAXIIStaticJSON(w http.ResponseWriter, r *http.Request, tag string, payload any) {
	h := w.Header()
	h.Set("ETag", `W/"`+tag+`"`)
	if validator(r.Header) == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", TAXIIMediaType)
	_ = json.NewEncoder(w).Encode(payload)
}

// handleTAXII2 serves the 5 read-only OASIS TAXII 2.1 endpoints under /control/taxii2.
// Strict evaluation order:
//  1. c.authorize(w, r) — unauthenticated callers ALWAYS get 401/403 (zero 404/406/429/304/ETag leakage)
//  2. c.taxiiLimiter    — zero-goroutine fixed-window rate limiter (429 + Retry-After: 1)
//  3. Accept check      — TAXII 2.1 content negotiation (406)
//  4. Route & collection ID validation (404)
//  5. Strict zero-regex query validation for /objects/ (400)
//  6. Single Store.SnapshotSince + weak ETag / 304 and response encoding
func (c *Console) handleTAXII2(w http.ResponseWriter, r *http.Request) {
	// 1. Authorization strictly precedes rate limit, Accept, routing, query parsing, and ETag.
	if !c.authorize(w, r) {
		return
	}
	h := w.Header()

	// 2. Zero-goroutine fixed-window rate limiter.
	if !c.taxiiLimiter.allow(time.Now()) {
		h.Set("Retry-After", "1")
		writeTAXIIError(w, http.StatusTooManyRequests, "Too Many Requests", "rate_limit_exceeded", "TAXII 2.1 rate limit exceeded")
		return
	}

	// 3. Accept header validation.
	if !isAcceptableTAXII2(r.Header) {
		writeTAXIIError(w, http.StatusNotAcceptable, "Not Acceptable", "not_acceptable", "Accept header must permit application/taxii+json;version=2.1")
		return
	}

	// 4. Route & collection ID resolution.
	p := r.URL.Path
	switch p {
	case TAXIIDiscoveryPath:
		writeTAXIIStaticJSON(w, r, "taxii2-v1-discovery", defaultTAXIIDiscovery())
		return
	case TAXIIAPIRootPath:
		writeTAXIIStaticJSON(w, r, "taxii2-v1-apiroot", defaultTAXIIAPIRoot())
		return
	case TAXIICollectionsPath:
		writeTAXIIStaticJSON(w, r, "taxii2-v1-collections-"+TAXIIVerdictsCollectionID, TAXIICollections{
			Collections: []TAXIICollection{defaultTAXIIVerdictsCollection()},
		})
		return
	}

	if id, ok := parseTAXII2CollectionDetailPath(p); ok {
		if !isKnownTAXIICollectionID(id) {
			writeTAXIIError(w, http.StatusNotFound, "Not Found", "collection_not_found", "Requested TAXII 2.1 collection does not exist")
			return
		}
		writeTAXIIStaticJSON(w, r, "taxii2-v1-collection-"+TAXIIVerdictsCollectionID, defaultTAXIIVerdictsCollection())
		return
	}

	if id, ok := parseTAXII2ObjectsPath(p); ok {
		if !isKnownTAXIICollectionID(id) {
			writeTAXIIError(w, http.StatusNotFound, "Not Found", "collection_not_found", "Requested TAXII 2.1 collection does not exist")
			return
		}

		// 5. Strict zero-regex query validation.
		opts, err := parseTAXII2ObjectsQuery(r.URL.RawQuery)
		if err != nil {
			writeTAXIIError(w, http.StatusBadRequest, "Bad Request", "invalid_query", "Invalid TAXII 2.1 objects query parameter")
			return
		}

		// 6. Single Store.SnapshotSince + query-scoped weak ETag / 304.
		qhash := taxii2ObjectsQueryHash(opts)
		prefix := "taxii2-v1-" + qhash + "-"
		prior := validator(r.Header)
		priorSnap := ""
		if strings.HasPrefix(prior, prefix) {
			priorSnap = strings.TrimPrefix(prior, prefix)
		}

		snap, snapStamp, changed := c.store.SnapshotSince(priorSnap)
		taxiiTag := prefix + snapStamp
		h.Set("ETag", `W/"`+taxiiTag+`"`)
		if !changed && prior == taxiiTag {
			w.WriteHeader(http.StatusNotModified)
			return
		}

		res := BuildTAXII2ObjectsFromSnapshot(snap, opts)
		if len(res.Envelope.Objects) > 0 {
			h.Set("X-TAXII-Date-Added-First", res.DateAddedFirst)
			h.Set("X-TAXII-Date-Added-Last", res.DateAddedLast)
		}
		h.Set("Content-Type", TAXIIMediaType)
		_ = json.NewEncoder(w).Encode(res.Envelope)
		return
	}

	writeTAXIIError(w, http.StatusNotFound, "Not Found", "endpoint_not_found", "Requested TAXII 2.1 endpoint does not exist")
}
