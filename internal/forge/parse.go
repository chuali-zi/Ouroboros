// Package forge provides an offline pure-Go compiler that converts OpenAPI 3.x,
// Swagger 2.0, HAR 1.2 captures, HTTP access logs, and plain HTTP route lists
// into validated, OpSec-clean Ouroboros scenario.json profiles.
package forge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// MaxInputBytes caps single specification inputs at 4 MiB.
	MaxInputBytes = 4 << 20
	// MaxEndpoints caps parsed endpoints per specification.
	MaxEndpoints = 512
	// MaxLuresCap caps compiled custom lures to match scene.Compile's 32-lure limit.
	MaxLuresCap = 32

	FormatAuto      = "auto"
	FormatOpenAPI   = "openapi"
	FormatSwagger   = "swagger"
	FormatHAR       = "har"
	FormatAccessLog = "accesslog"
	FormatRoutes    = "routes"
)

// AuthScheme describes an authentication scheme extracted from an API specification.
type AuthScheme struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	In     string `json:"in,omitempty"`
	Scheme string `json:"scheme,omitempty"`
}

// Endpoint represents a single normalized API route extracted from a specification.
type Endpoint struct {
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	Summary     string   `json:"summary,omitempty"`
	OperationID string   `json:"operation_id,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Auth        bool     `json:"auth,omitempty"`
}

// Spec is the normalized intermediate representation parsed from OpenAPI 3.x,
// Swagger 2.0, or plain route lists.
type Spec struct {
	Format      string       `json:"format"`
	SpecVersion string       `json:"spec_version,omitempty"`
	Title       string       `json:"title,omitempty"`
	APIVersion  string       `json:"api_version,omitempty"`
	Description string       `json:"description,omitempty"`
	BasePath    string       `json:"base_path,omitempty"`
	Hosts       []string     `json:"hosts,omitempty"`
	AuthSchemes []AuthScheme `json:"auth_schemes,omitempty"`
	Endpoints   []Endpoint   `json:"endpoints"`
}

var httpMethods = map[string]bool{
	"GET":     true,
	"POST":    true,
	"PUT":     true,
	"PATCH":   true,
	"DELETE":  true,
	"HEAD":    true,
	"OPTIONS": true,
	"TRACE":   true,
}

type apiInfo struct {
	Title       string `json:"title"`
	Version     string `json:"version"`
	Description string `json:"description"`
}

type openAPIServerVar struct {
	Default string `json:"default"`
}

type openAPIServer struct {
	URL       string                      `json:"url"`
	Variables map[string]openAPIServerVar `json:"variables"`
}

type openAPISecurityScheme struct {
	Type   string `json:"type"`
	In     string `json:"in"`
	Scheme string `json:"scheme"`
}

type openAPIComponents struct {
	SecuritySchemes map[string]openAPISecurityScheme `json:"securitySchemes"`
}

type openAPIDoc struct {
	OpenAPI    string                     `json:"openapi"`
	Info       apiInfo                    `json:"info"`
	Servers    []openAPIServer            `json:"servers"`
	Paths      map[string]json.RawMessage `json:"paths"`
	Components openAPIComponents          `json:"components"`
	Security   []map[string][]string      `json:"security"`
}

type swaggerSecurityDef struct {
	Type string `json:"type"`
	In   string `json:"in"`
}

type swaggerDoc struct {
	Swagger             string                        `json:"swagger"`
	Info                apiInfo                       `json:"info"`
	Host                string                        `json:"host"`
	BasePath            string                        `json:"basePath"`
	Paths               map[string]json.RawMessage    `json:"paths"`
	SecurityDefinitions map[string]swaggerSecurityDef `json:"securityDefinitions"`
	Security            []map[string][]string         `json:"security"`
}

type operationDoc struct {
	Summary     string                 `json:"summary"`
	OperationID string                 `json:"operationId"`
	Tags        []string               `json:"tags"`
	Security    *[]map[string][]string `json:"security"`
}

type jsonProbe struct {
	OpenAPI string          `json:"openapi"`
	Swagger string          `json:"swagger"`
	Log     json.RawMessage `json:"log"`
}

type harDoc struct {
	Log *harLog `json:"log"`
}

type harLog struct {
	Version string     `json:"version"`
	Entries []harEntry `json:"entries"`
}

type harEntry struct {
	Request harRequest `json:"request"`
}

type harRequest struct {
	Method  string      `json:"method"`
	URL     string      `json:"url"`
	Headers []harHeader `json:"headers"`
}

// harHeader intentionally omits the "value" field so sensitive credentials
// (Authorization, Cookie, X-API-Key, X-Auth-Token, Proxy-Authorization) are
// never decoded or propagated into Spec.
type harHeader struct {
	Name string `json:"name"`
}

var harAuthHeaderSchemes = map[string]AuthScheme{
	"authorization":       {Name: "authorization", Type: "http", In: "header"},
	"proxy-authorization": {Name: "proxy-authorization", Type: "http", In: "header"},
	"cookie":              {Name: "cookie", Type: "apiKey", In: "cookie"},
	"x-api-key":           {Name: "x-api-key", Type: "apiKey", In: "header"},
	"x-auth-token":        {Name: "x-auth-token", Type: "apiKey", In: "header"},
}

func validateInputBytes(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("input is empty")
	}
	if len(raw) > MaxInputBytes {
		return nil, fmt.Errorf("input exceeds maximum size of %d bytes", MaxInputBytes)
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("input is not valid UTF-8")
	}
	// Strip UTF-8 BOM if present.
	trimmed := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) == 0 {
		return nil, errors.New("input is empty")
	}
	return trimmed, nil
}

// ParseFormat dispatches parsing according to format
// ("auto", "openapi", "swagger", "har", "accesslog", or "routes").
func ParseFormat(raw []byte, format string) (*Spec, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", FormatAuto:
		return ParseAuto(raw)
	case FormatOpenAPI:
		return ParseOpenAPI(raw)
	case FormatSwagger:
		return ParseSwagger(raw)
	case FormatHAR:
		return ParseHAR(raw)
	case FormatAccessLog:
		return ParseAccessLog(raw)
	case FormatRoutes:
		return ParseRoutes(raw)
	default:
		return nil, fmt.Errorf("unsupported format %q (expected auto, openapi, swagger, har, accesslog, or routes)", format)
	}
}

// ParseAuto detects OpenAPI 3.x JSON, Swagger 2.0 JSON, HAR 1.2 JSON,
// HTTP access logs (Common/Combined/Nginx/Envoy), or plain route lists.
func ParseAuto(raw []byte) (*Spec, error) {
	trimmed, err := validateInputBytes(raw)
	if err != nil {
		return nil, err
	}
	if trimmed[0] == '{' {
		var probe jsonProbe
		if err := json.Unmarshal(trimmed, &probe); err != nil {
			return nil, fmt.Errorf("invalid JSON specification: %w", err)
		}
		if strings.TrimSpace(probe.OpenAPI) != "" {
			return ParseOpenAPI(raw)
		}
		if strings.TrimSpace(probe.Swagger) != "" {
			return ParseSwagger(raw)
		}
		logRaw := bytes.TrimSpace(probe.Log)
		if len(logRaw) > 0 && logRaw[0] == '{' {
			return ParseHAR(raw)
		}
		return nil, errors.New("unrecognized JSON specification: expected OpenAPI 3.x (\"openapi\"), Swagger 2.0 (\"swagger\"), or HAR 1.2 (\"log\")")
	}
	if looksLikeAccessLog(trimmed) {
		return ParseAccessLog(raw)
	}
	return ParseRoutes(raw)
}

// ParseOpenAPI parses an OpenAPI 3.x JSON document into a normalized Spec.
func ParseOpenAPI(raw []byte) (*Spec, error) {
	trimmed, err := validateInputBytes(raw)
	if err != nil {
		return nil, err
	}
	if trimmed[0] != '{' {
		return nil, errors.New("openapi specification must be a JSON object")
	}
	var doc openAPIDoc
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("parse openapi JSON: %w", err)
	}
	specVer := strings.TrimSpace(doc.OpenAPI)
	if !strings.HasPrefix(specVer, "3.") {
		return nil, fmt.Errorf("unsupported openapi version %q (expected 3.x)", specVer)
	}

	var hosts []string
	seenHosts := make(map[string]bool)
	var basePath string
	for _, srv := range doc.Servers {
		resolved := resolveServerVariables(strings.TrimSpace(srv.URL), srv.Variables)
		if resolved == "" {
			continue
		}
		host, srvPath := extractHostAndPath(resolved)
		if host != "" && !seenHosts[host] {
			seenHosts[host] = true
			hosts = append(hosts, host)
		}
		if basePath == "" && srvPath != "" {
			basePath = srvPath
		}
	}

	schemes := make([]AuthScheme, 0, len(doc.Components.SecuritySchemes))
	for name, s := range doc.Components.SecuritySchemes {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		schemes = append(schemes, AuthScheme{
			Name:   name,
			Type:   strings.TrimSpace(s.Type),
			In:     strings.TrimSpace(s.In),
			Scheme: strings.TrimSpace(s.Scheme),
		})
	}
	sortAuthSchemes(schemes)

	endpoints, err := extractPathEndpoints(doc.Paths, basePath, hasNamedSecurity(doc.Security))
	if err != nil {
		return nil, fmt.Errorf("parse openapi paths: %w", err)
	}
	if len(endpoints) == 0 {
		return nil, errors.New("openapi specification contains no valid endpoints")
	}

	return &Spec{
		Format:      FormatOpenAPI,
		SpecVersion: specVer,
		Title:       strings.TrimSpace(doc.Info.Title),
		APIVersion:  strings.TrimSpace(doc.Info.Version),
		Description: strings.TrimSpace(doc.Info.Description),
		BasePath:    basePath,
		Hosts:       hosts,
		AuthSchemes: schemes,
		Endpoints:   endpoints,
	}, nil
}

// ParseSwagger parses a Swagger 2.0 JSON document into a normalized Spec.
func ParseSwagger(raw []byte) (*Spec, error) {
	trimmed, err := validateInputBytes(raw)
	if err != nil {
		return nil, err
	}
	if trimmed[0] != '{' {
		return nil, errors.New("swagger specification must be a JSON object")
	}
	var doc swaggerDoc
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("parse swagger JSON: %w", err)
	}
	specVer := strings.TrimSpace(doc.Swagger)
	if specVer != "2.0" {
		return nil, fmt.Errorf("unsupported swagger version %q (expected \"2.0\")", specVer)
	}

	var hosts []string
	if h := normalizeHost(doc.Host); h != "" {
		hosts = append(hosts, h)
	}
	basePath := normalizeBasePath(doc.BasePath)

	schemes := make([]AuthScheme, 0, len(doc.SecurityDefinitions))
	for name, s := range doc.SecurityDefinitions {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		schemeVal := ""
		if strings.EqualFold(strings.TrimSpace(s.Type), "basic") {
			schemeVal = "basic"
		}
		schemes = append(schemes, AuthScheme{
			Name:   name,
			Type:   strings.TrimSpace(s.Type),
			In:     strings.TrimSpace(s.In),
			Scheme: schemeVal,
		})
	}
	sortAuthSchemes(schemes)

	endpoints, err := extractPathEndpoints(doc.Paths, basePath, hasNamedSecurity(doc.Security))
	if err != nil {
		return nil, fmt.Errorf("parse swagger paths: %w", err)
	}
	if len(endpoints) == 0 {
		return nil, errors.New("swagger specification contains no valid endpoints")
	}

	return &Spec{
		Format:      FormatSwagger,
		SpecVersion: specVer,
		Title:       strings.TrimSpace(doc.Info.Title),
		APIVersion:  strings.TrimSpace(doc.Info.Version),
		Description: strings.TrimSpace(doc.Info.Description),
		BasePath:    basePath,
		Hosts:       hosts,
		AuthSchemes: schemes,
		Endpoints:   endpoints,
	}, nil
}

// ParseRoutes parses a line-oriented route list (`METHOD /path`, `/path`, or full HTTP/HTTPS URLs).
func ParseRoutes(raw []byte) (*Spec, error) {
	trimmed, err := validateInputBytes(raw)
	if err != nil {
		return nil, err
	}

	var hosts []string
	seenHosts := make(map[string]bool)
	seenEndpoints := make(map[string]bool)
	var endpoints []Endpoint

	lines := strings.Split(string(trimmed), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		tokens := strings.Fields(line)
		var cleanTokens []string
		for _, tok := range tokens {
			if strings.HasPrefix(tok, "#") {
				break
			}
			cleanTokens = append(cleanTokens, tok)
		}
		if len(cleanTokens) == 0 {
			continue
		}

		method := "GET"
		target := ""
		upper0 := strings.ToUpper(cleanTokens[0])
		if httpMethods[upper0] {
			if len(cleanTokens) < 2 {
				continue
			}
			method = upper0
			target = cleanTokens[1]
		} else {
			target = cleanTokens[0]
		}

		host, routePath, ok := parseRouteTarget(target)
		if !ok {
			continue
		}
		if host != "" && !seenHosts[host] {
			seenHosts[host] = true
			hosts = append(hosts, host)
		}

		key := method + " " + routePath
		if seenEndpoints[key] {
			continue
		}
		seenEndpoints[key] = true
		endpoints = append(endpoints, Endpoint{
			Method: method,
			Path:   routePath,
		})
	}

	if len(endpoints) == 0 {
		return nil, errors.New("route list contains no valid endpoints")
	}

	sortEndpoints(endpoints)
	if len(endpoints) > MaxEndpoints {
		endpoints = endpoints[:MaxEndpoints]
	}

	return &Spec{
		Format:    FormatRoutes,
		Hosts:     hosts,
		Endpoints: endpoints,
	}, nil
}

type endpointCounter struct {
	ep   Endpoint
	hits int
}

// ParseHAR parses a HAR 1.2 JSON capture into a normalized Spec.
// All query parameters, URL userinfo, fragments, and HTTP header values are
// strictly stripped; authentication metadata is inferred solely from sensitive
// header names so zero secret bytes enter Spec.
func ParseHAR(raw []byte) (*Spec, error) {
	trimmed, err := validateInputBytes(raw)
	if err != nil {
		return nil, err
	}
	if trimmed[0] != '{' {
		return nil, errors.New("har specification must be a JSON object")
	}
	var doc harDoc
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("parse har JSON: %w", err)
	}
	if doc.Log == nil {
		return nil, errors.New("har specification missing \"log\" object")
	}

	var hosts []string
	seenHosts := make(map[string]bool)
	seenSchemes := make(map[string]bool)
	var schemes []AuthScheme
	counts := make(map[string]*endpointCounter)

	for _, entry := range doc.Log.Entries {
		method := strings.ToUpper(strings.TrimSpace(entry.Request.Method))
		if !httpMethods[method] {
			continue
		}
		host, normPath, ok := parseHARURL(entry.Request.URL)
		if !ok {
			continue
		}
		if host != "" && !seenHosts[host] {
			seenHosts[host] = true
			hosts = append(hosts, host)
		}

		entryAuth := false
		for _, h := range entry.Request.Headers {
			lowerName := strings.ToLower(strings.TrimSpace(h.Name))
			if scheme, sensitive := harAuthHeaderSchemes[lowerName]; sensitive {
				entryAuth = true
				if !seenSchemes[scheme.Name] {
					seenSchemes[scheme.Name] = true
					schemes = append(schemes, scheme)
				}
			}
		}

		key := method + " " + normPath
		if c, exists := counts[key]; exists {
			c.hits++
			if entryAuth {
				c.ep.Auth = true
			}
		} else {
			counts[key] = &endpointCounter{
				ep: Endpoint{
					Method: method,
					Path:   normPath,
					Auth:   entryAuth,
				},
				hits: 1,
			}
		}
	}

	if len(counts) == 0 {
		return nil, errors.New("har specification contains no valid endpoints")
	}

	sortAuthSchemes(schemes)
	endpoints := finalizeCountedEndpoints(counts)

	return &Spec{
		Format:      FormatHAR,
		SpecVersion: strings.TrimSpace(doc.Log.Version),
		Hosts:       hosts,
		AuthSchemes: schemes,
		Endpoints:   endpoints,
	}, nil
}

// ParseAccessLog parses Common, Combined, Nginx, and Envoy HTTP access logs
// using a pure-lexical zero-regexp scanner. Dynamic path segments are normalized
// to {id}, endpoints are capped by hit frequency to MaxEndpoints (512), and
// results are emitted in canonical sorted order.
func ParseAccessLog(raw []byte) (*Spec, error) {
	trimmed, err := validateInputBytes(raw)
	if err != nil {
		return nil, err
	}

	counts := make(map[string]*endpointCounter)
	hostCounts := make(map[string]int)

	rem := trimmed
	for len(rem) > 0 {
		var lineBytes []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			lineBytes = rem[:nl]
			rem = rem[nl+1:]
		} else {
			lineBytes = rem
			rem = nil
		}
		line := strings.TrimSpace(strings.TrimSuffix(string(lineBytes), "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		method, normPath, host, ok := parseAccessLogLine(line)
		if !ok {
			continue
		}
		if host != "" {
			hostCounts[host]++
		}
		key := method + " " + normPath
		if c, exists := counts[key]; exists {
			c.hits++
		} else {
			counts[key] = &endpointCounter{
				ep: Endpoint{
					Method: method,
					Path:   normPath,
				},
				hits: 1,
			}
		}
	}

	if len(counts) == 0 {
		return nil, errors.New("access log contains no valid endpoints")
	}

	endpoints := finalizeCountedEndpoints(counts)

	var hosts []string
	if len(hostCounts) > 0 {
		type hostHit struct {
			host string
			hits int
		}
		hl := make([]hostHit, 0, len(hostCounts))
		for h, n := range hostCounts {
			hl = append(hl, hostHit{host: h, hits: n})
		}
		sort.Slice(hl, func(i, j int) bool {
			if hl[i].hits != hl[j].hits {
				return hl[i].hits > hl[j].hits
			}
			return hl[i].host < hl[j].host
		})
		hosts = make([]string, len(hl))
		for i, item := range hl {
			hosts[i] = item.host
		}
	}

	return &Spec{
		Format:    FormatAccessLog,
		Hosts:     hosts,
		Endpoints: endpoints,
	}, nil
}

func finalizeCountedEndpoints(counts map[string]*endpointCounter) []Endpoint {
	items := make([]*endpointCounter, 0, len(counts))
	for _, c := range counts {
		items = append(items, c)
	}
	if len(items) > MaxEndpoints {
		sort.Slice(items, func(i, j int) bool {
			if items[i].hits != items[j].hits {
				return items[i].hits > items[j].hits
			}
			if items[i].ep.Path != items[j].ep.Path {
				return items[i].ep.Path < items[j].ep.Path
			}
			return items[i].ep.Method < items[j].ep.Method
		})
		items = items[:MaxEndpoints]
	}
	endpoints := make([]Endpoint, len(items))
	for i, c := range items {
		endpoints[i] = c.ep
	}
	sortEndpoints(endpoints)
	return endpoints
}

func looksLikeAccessLog(trimmed []byte) bool {
	rem := trimmed
	checked := 0
	for len(rem) > 0 && checked < 32 {
		var lineBytes []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			lineBytes = rem[:nl]
			rem = rem[nl+1:]
		} else {
			lineBytes = rem
			rem = nil
		}
		line := strings.TrimSpace(strings.TrimSuffix(string(lineBytes), "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		checked++
		if _, _, _, ok := parseAccessLogLine(line); ok {
			return true
		}
	}
	return false
}

type quotedToken struct {
	start int
	end   int
	val   string
}

// scanQuotedTokens extracts up to 32 double-quoted tokens from line using pure
// lexical scanning while respecting backslash-escaped quotes.
func scanQuotedTokens(line string) []quotedToken {
	const maxTokens = 32
	var tokens []quotedToken
	for i := 0; i < len(line) && len(tokens) < maxTokens; i++ {
		if line[i] != '"' {
			continue
		}
		start := i
		i++
		valStart := i
		closed := false
		for i < len(line) {
			if line[i] == '\\' && i+1 < len(line) {
				i += 2
				continue
			}
			if line[i] == '"' {
				tokens = append(tokens, quotedToken{
					start: start,
					end:   i + 1,
					val:   line[valStart:i],
				})
				closed = true
				break
			}
			i++
		}
		if !closed {
			break
		}
	}
	return tokens
}

func extractAccessLogRequest(quoted string) (method, target string, ok bool) {
	parts := strings.Fields(quoted)
	if len(parts) != 3 {
		return "", "", false
	}
	m := strings.ToUpper(parts[0])
	if !httpMethods[m] {
		return "", "", false
	}
	proto := strings.ToUpper(parts[2])
	if !strings.HasPrefix(proto, "HTTP/") || len(proto) <= len("HTTP/") {
		return "", "", false
	}
	if parts[1] == "" {
		return "", "", false
	}
	return m, parts[1], true
}

func parseAccessLogLine(line string) (method, normPath, host string, ok bool) {
	tokens := scanQuotedTokens(line)
	if len(tokens) == 0 {
		return "", "", "", false
	}
	reqIdx := -1
	var target string
	for i, tok := range tokens {
		if m, t, valid := extractAccessLogRequest(tok.val); valid {
			method = m
			target = t
			reqIdx = i
			break
		}
	}
	if reqIdx < 0 {
		return "", "", "", false
	}

	targetHost, cleanedPath, validTarget := parseHARURL(target)
	if !validTarget {
		return "", "", "", false
	}
	normPath = cleanedPath
	host = targetHost

	if host == "" {
		// 1. Nginx vhost prefix format: "<vhost> <client-ip> ..."
		prefix := strings.TrimSpace(line[:tokens[reqIdx].start])
		if prefix != "" && prefix[0] != '[' {
			fields := strings.Fields(prefix)
			if len(fields) >= 2 && isIPToken(fields[1]) {
				if h, ok := isUsableAccessLogHost(fields[0]); ok {
					host = h
				}
			}
		}
	}
	if host == "" {
		// 2. Nginx/custom trailing key=value host attributes (outside quoted strings).
		if h := extractKVHost(line[tokens[reqIdx].end:]); h != "" {
			host = h
		}
	}
	if host == "" && len(line) > 0 && line[0] == '[' && reqIdx == 0 && len(tokens) >= 5 {
		// 3. Envoy default access log format: quoted[4] is %REQ(:AUTHORITY)%.
		if h, ok := isUsableAccessLogHost(tokens[4].val); ok {
			host = h
		}
	}

	return method, normPath, host, true
}

func extractKVHost(suffix string) string {
	i := 0
	n := len(suffix)
	for i < n {
		for i < n && (suffix[i] == ' ' || suffix[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		// Skip standalone quoted tokens (e.g., Referer, User-Agent) so they cannot spoof host=.
		if suffix[i] == '"' {
			i++
			for i < n {
				if suffix[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if suffix[i] == '"' {
					i++
					break
				}
				i++
			}
			continue
		}
		tokStart := i
		eqIdx := -1
		for i < n && suffix[i] != ' ' && suffix[i] != '\t' {
			if suffix[i] == '=' && eqIdx < 0 {
				eqIdx = i
				if i+1 < n && suffix[i+1] == '"' {
					i += 2
					for i < n {
						if suffix[i] == '\\' && i+1 < n {
							i += 2
							continue
						}
						if suffix[i] == '"' {
							i++
							break
						}
						i++
					}
					break
				}
			}
			i++
		}
		if eqIdx <= tokStart {
			continue
		}
		key := strings.ToLower(suffix[tokStart:eqIdx])
		switch key {
		case "host", "authority", "server_name", "vhost":
			val := suffix[eqIdx+1 : i]
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
			if h, ok := isUsableAccessLogHost(val); ok {
				return h
			}
		}
	}
	return ""
}

func isIPToken(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	return net.ParseIP(s) != nil
}

func isUsableAccessLogHost(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "-" || strings.Contains(s, "://") || strings.ContainsAny(s, "/\\ \t\r\n") {
		return "", false
	}
	h := normalizeHost(s)
	if h == "" || !strings.Contains(h, ".") || isLoopbackOrIP(h) || !isValidDomain(h) {
		return "", false
	}
	return h, true
}

func parseHARURL(rawURL string) (host, normPath string, ok bool) {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return "", "", false
	}
	// Strip query string and fragment before URL parsing so query secrets never enter Spec.
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return "", "", false
	}

	var rawPath string
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "", "", false
		}
		if strings.Contains(u.Path, "..") || strings.Contains(strings.ToLower(s), "%2e%2e") {
			return "", "", false
		}
		host = normalizeHost(u.Host)
		rawPath = u.Path
		if rawPath == "" {
			rawPath = "/"
		}
		if cleanRoutePath(rawPath) == "" {
			rawPath = u.EscapedPath()
			if rawPath == "" {
				rawPath = "/"
			}
		}
	} else if strings.HasPrefix(s, "/") {
		if strings.Contains(strings.ToLower(s), "%2e%2e") {
			return "", "", false
		}
		rawPath = s
	} else {
		return "", "", false
	}

	cleaned := cleanRoutePath(rawPath)
	if cleaned == "" {
		return "", "", false
	}
	return host, normalizeDynamicPath(cleaned), true
}

// normalizeDynamicPath replaces pure-numeric, RFC 4122 UUID, and >=16-char hex
// path segments with "{id}" using pure lexical byte checks (preserving short
// version/service labels such as v1, v2, and s3).
func normalizeDynamicPath(p string) string {
	if p == "" || p == "/" {
		return p
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	changed := false
	for i, seg := range segs {
		if isDynamicIDSegment(seg) {
			segs[i] = "{id}"
			changed = true
		}
	}
	if !changed {
		return p
	}
	return "/" + strings.Join(segs, "/")
}

func isDynamicIDSegment(seg string) bool {
	if seg == "" {
		return false
	}
	return isAllDigits(seg) || isUUIDSegment(seg) || isLongHexSegment(seg)
}

func isUUIDSegment(seg string) bool {
	if len(seg) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := seg[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !isASCIIHex(c) {
			return false
		}
	}
	return true
}

func isLongHexSegment(seg string) bool {
	if len(seg) < 16 {
		return false
	}
	for i := 0; i < len(seg); i++ {
		if !isASCIIHex(seg[i]) {
			return false
		}
	}
	return true
}

func isASCIIHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func resolveServerVariables(rawURL string, vars map[string]openAPIServerVar) string {
	if rawURL == "" || len(vars) == 0 || !strings.Contains(rawURL, "{") {
		return rawURL
	}
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := rawURL
	for _, k := range keys {
		def := strings.TrimSpace(vars[k].Default)
		if def != "" {
			out = strings.ReplaceAll(out, "{"+k+"}", def)
		}
	}
	return out
}

func extractHostAndPath(rawURL string) (host string, basePath string) {
	if rawURL == "" {
		return "", ""
	}
	lower := strings.ToLower(rawURL)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(rawURL)
		if err != nil {
			return "", ""
		}
		return normalizeHost(u.Host), normalizeBasePath(u.Path)
	}
	if strings.HasPrefix(rawURL, "/") {
		return "", normalizeBasePath(rawURL)
	}
	// Handle scheme-less host/path like "api.example.com/v2".
	if u, err := url.Parse("https://" + rawURL); err == nil && u.Host != "" {
		return normalizeHost(u.Host), normalizeBasePath(u.Path)
	}
	return "", ""
}

func normalizeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip scheme if accidentally included.
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" || len(s) > 96 || strings.ContainsAny(s, " \t\r\n{}<>") {
		return ""
	}
	return s
}

func normalizeBasePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return ""
	}
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	p = strings.TrimRight(p, "/")
	if p == "" || p == "/" {
		return ""
	}
	return p
}

func joinAPIPath(basePath, pathKey string) string {
	p := strings.TrimSpace(pathKey)
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if basePath != "" {
		if p == "/" {
			p = basePath
		} else if p != basePath && !strings.HasPrefix(p, basePath+"/") {
			p = basePath + p
		}
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func parseRouteTarget(target string) (host string, routePath string, ok bool) {
	lower := strings.ToLower(target)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			return "", "", false
		}
		h := normalizeHost(u.Host)
		p := u.Path
		if p == "" {
			p = "/"
		}
		p = cleanRoutePath(p)
		if p == "" {
			return "", "", false
		}
		return h, p, true
	}
	if !strings.HasPrefix(target, "/") {
		return "", "", false
	}
	if idx := strings.IndexAny(target, "?#"); idx >= 0 {
		target = target[:idx]
	}
	p := cleanRoutePath(target)
	if p == "" {
		return "", "", false
	}
	return "", p, true
}

func cleanRoutePath(p string) string {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	if strings.Contains(p, "..") {
		return ""
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x21 || c > 0x7e || c == '\\' {
			return ""
		}
	}
	return p
}

func hasNamedSecurity(sec []map[string][]string) bool {
	for _, req := range sec {
		if len(req) > 0 {
			return true
		}
	}
	return false
}

func extractPathEndpoints(paths map[string]json.RawMessage, basePath string, defaultAuth bool) ([]Endpoint, error) {
	if len(paths) == 0 {
		return nil, nil
	}

	// Sort raw path keys first for deterministic processing.
	pathKeys := make([]string, 0, len(paths))
	for k := range paths {
		pathKeys = append(pathKeys, k)
	}
	sort.Strings(pathKeys)

	seen := make(map[string]bool)
	var endpoints []Endpoint

	for _, rawKey := range pathKeys {
		trimmedKey := strings.TrimSpace(rawKey)
		// Skip specification extensions like x-internal and empty keys.
		if !strings.HasPrefix(trimmedKey, "/") {
			continue
		}
		rawItem := bytes.TrimSpace(paths[rawKey])
		if len(rawItem) == 0 || bytes.Equal(rawItem, []byte("null")) || rawItem[0] != '{' {
			continue
		}

		var itemMap map[string]json.RawMessage
		if err := json.Unmarshal(rawItem, &itemMap); err != nil {
			return nil, fmt.Errorf("path %q: %w", rawKey, err)
		}

		var itemSummary string
		if sRaw, ok := itemMap["summary"]; ok {
			_ = json.Unmarshal(sRaw, &itemSummary)
			itemSummary = strings.TrimSpace(itemSummary)
		}

		fullPath := joinAPIPath(basePath, trimmedKey)
		if cleanRoutePath(fullPath) == "" {
			continue
		}

		methodKeys := make([]string, 0, len(itemMap))
		for mk := range itemMap {
			methodKeys = append(methodKeys, mk)
		}
		sort.Strings(methodKeys)

		for _, mk := range methodKeys {
			upperMethod := strings.ToUpper(strings.TrimSpace(mk))
			if !httpMethods[upperMethod] {
				continue
			}
			opRaw := bytes.TrimSpace(itemMap[mk])
			if len(opRaw) == 0 || bytes.Equal(opRaw, []byte("null")) || opRaw[0] != '{' {
				continue
			}
			var op operationDoc
			if err := json.Unmarshal(opRaw, &op); err != nil {
				return nil, fmt.Errorf("path %q %s: %w", rawKey, upperMethod, err)
			}

			dedupKey := upperMethod + " " + fullPath
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true

			auth := defaultAuth
			if op.Security != nil {
				auth = hasNamedSecurity(*op.Security)
			}
			summary := strings.TrimSpace(op.Summary)
			if summary == "" {
				summary = itemSummary
			}
			var tags []string
			seenTag := make(map[string]bool)
			for _, t := range op.Tags {
				t = strings.TrimSpace(t)
				if t != "" && !seenTag[t] {
					seenTag[t] = true
					tags = append(tags, t)
				}
			}

			endpoints = append(endpoints, Endpoint{
				Method:      upperMethod,
				Path:        fullPath,
				Summary:     summary,
				OperationID: strings.TrimSpace(op.OperationID),
				Tags:        tags,
				Auth:        auth,
			})
		}
	}

	sortEndpoints(endpoints)
	if len(endpoints) > MaxEndpoints {
		endpoints = endpoints[:MaxEndpoints]
	}
	return endpoints, nil
}

func sortEndpoints(eps []Endpoint) {
	sort.Slice(eps, func(i, j int) bool {
		if eps[i].Path != eps[j].Path {
			return eps[i].Path < eps[j].Path
		}
		return eps[i].Method < eps[j].Method
	})
}

func sortAuthSchemes(schemes []AuthScheme) {
	sort.Slice(schemes, func(i, j int) bool {
		if schemes[i].Name != schemes[j].Name {
			return schemes[i].Name < schemes[j].Name
		}
		return schemes[i].Type < schemes[j].Type
	})
}
