// Package forge provides an offline pure-Go compiler that converts OpenAPI 3.x,
// Swagger 2.0, and plain HTTP route lists into validated, OpSec-clean Ouroboros
// scenario.json profiles.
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

	FormatAuto    = "auto"
	FormatOpenAPI = "openapi"
	FormatSwagger = "swagger"
	FormatRoutes  = "routes"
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
	OpenAPI string `json:"openapi"`
	Swagger string `json:"swagger"`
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

// ParseFormat dispatches parsing according to format ("auto", "openapi", "swagger", or "routes").
func ParseFormat(raw []byte, format string) (*Spec, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", FormatAuto:
		return ParseAuto(raw)
	case FormatOpenAPI:
		return ParseOpenAPI(raw)
	case FormatSwagger:
		return ParseSwagger(raw)
	case FormatRoutes:
		return ParseRoutes(raw)
	default:
		return nil, fmt.Errorf("unsupported format %q (expected auto, openapi, swagger, or routes)", format)
	}
}

// ParseAuto detects OpenAPI 3.x JSON, Swagger 2.0 JSON, or plain route lists.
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
		return nil, errors.New("unrecognized JSON specification: expected OpenAPI 3.x (\"openapi\") or Swagger 2.0 (\"swagger\")")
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
