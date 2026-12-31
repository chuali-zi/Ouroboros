// Package doctor implements Ouroboros v7.2.0 pre-deployment security,
// operational security (OpSec), artifact integrity, signed bundle auditing,
// and live loopback Console verification checks with zero external dependencies
// and zero process execution.
package doctor

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/bridge"
	"github.com/chuali-zi/Ouroboros/internal/bundle"
	"github.com/chuali-zi/Ouroboros/internal/edge"
	"github.com/chuali-zi/Ouroboros/internal/federation"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/tlsfp"
)

const (
	// SchemaVersion identifies the structured JSON output schema for doctor reports.
	SchemaVersion = "ouroboros-doctor-v1"
	// Version is the semantic release version reported by doctor.
	Version = "v7.2.0"

	// SeverityPass indicates a check passed without warnings.
	SeverityPass = "pass"
	// SeverityWarn indicates a non-fatal advisory warning (Passed remains true).
	SeverityWarn = "warn"
	// SeverityFail indicates a hard security or integrity failure (Passed is false).
	SeverityFail = "fail"

	// DefaultExpectedMetricFamilies is the frozen v7.2.0 Core Console OpenMetrics family count.
	DefaultExpectedMetricFamilies = 72
	// DefaultProbeTimeout bounds live loopback Console HTTP probe requests.
	DefaultProbeTimeout = 5 * time.Second
	// DefaultCertWarnWindow warns when a valid TLS certificate expires within 72 hours.
	DefaultCertWarnWindow = 72 * time.Hour
	// DefaultBundleWarnWindow warns when a valid signed policy bundle expires within 24 hours.
	DefaultBundleWarnWindow = 24 * time.Hour

	maxConsoleKeyFileBytes = 132
	minConsoleKeyBytes     = 32
	maxConsoleKeyBytes     = 128
	maxMetricsProbeBytes   = 512 << 10
	spoofedAuthorityHost   = "evil.example"

	checkScenarioOpSec         = "scenario_opsec"
	checkConsoleKeyPerms       = "console_key_perms"
	checkFederationKeyPerms    = "federation_key_perms"
	checkTLSCertAudit          = "tls_cert_audit"
	checkEdgePolicyAudit       = "edge_policy_audit"
	checkBridgeBundlePreflight = "bridge_bundle_preflight"
	checkLiveConsoleProbe      = "live_console_probe"
	checkSignedBundleAudit     = "signed_bundle_audit"
)

var (
	opsecHardForbidden = []string{"ouroboros", "hl_sid", "hlia"}
	opsecDemoMarkers   = []string{"helios", "hlk"}
	opsecAllMarkers    = []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
)

// Options configures which deployment artifacts and live loopback endpoints
// Run audits. Empty paths/URLs mark the corresponding check as skipped.
// When both BundleFile and BundleKeyFile are empty, Run strictly emits only
// the original 7 checks for full backward compatibility.
type Options struct {
	ScenarioPath           string
	ConsoleKeyFile         string
	FedKeyFile             string
	TLSCertFile            string
	TLSKeyFile             string
	PlanPath               string
	BundleDir              string
	BundleFile             string
	BundleKeyFile          string
	LiveConsoleURL         string
	Now                    time.Time
	HTTPClient             *http.Client
	ExpectedMetricFamilies int
}

// Check records the deterministic outcome of a single doctor audit check.
type Check struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Passed   bool   `json:"passed"`
	Skipped  bool   `json:"skipped,omitempty"`
	Detail   string `json:"detail"`
}

// Report aggregates the fixed-order deployment audit checks (7 core checks by
// default, plus an 8th signed_bundle_audit check when BundleFile or
// BundleKeyFile is specified).
type Report struct {
	SchemaVersion string  `json:"schema_version"`
	Version       string  `json:"version"`
	Passed        bool    `json:"passed"`
	PassCount     int     `json:"pass_count"`
	WarnCount     int     `json:"warn_count"`
	FailCount     int     `json:"fail_count"`
	Checks        []Check `json:"checks"`
}

// Run executes deployment audit checks in fixed order and returns a structured
// Report. Unconfigured core targets are reported as skipped and excluded from
// PassCount/WarnCount/FailCount. When BundleFile and BundleKeyFile are both
// empty, strictly the original 7 checks are emitted; when either is set, an
// 8th signed_bundle_audit check is appended. Report.Passed is true iff FailCount == 0.
func Run(ctx context.Context, opts Options) *Report {
	if ctx == nil {
		ctx = context.Background()
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	expectedFamilies := opts.ExpectedMetricFamilies
	if expectedFamilies <= 0 {
		expectedFamilies = DefaultExpectedMetricFamilies
	}

	c1 := runScenarioOpSec(opts.ScenarioPath)
	c2, consoleKey := runConsoleKeyPerms(opts.ConsoleKeyFile)
	defer clear(consoleKey)
	c3 := runFederationKeyPerms(opts.FedKeyFile)
	c4 := runTLSCertAudit(opts.TLSCertFile, opts.TLSKeyFile, now)
	c5 := runEdgePolicyAudit(opts.PlanPath)
	c6 := runBridgeBundlePreflight(opts.BundleDir, now)
	c7 := runLiveConsoleProbe(ctx, opts.LiveConsoleURL, opts.ConsoleKeyFile, consoleKey, c2, expectedFamilies, opts.HTTPClient)

	checks := []Check{c1, c2, c3, c4, c5, c6, c7}
	if strings.TrimSpace(opts.BundleFile) != "" || strings.TrimSpace(opts.BundleKeyFile) != "" {
		c8 := runSignedBundleAudit(opts.BundleFile, opts.BundleKeyFile, now)
		checks = append(checks, c8)
	}

	rep := &Report{
		SchemaVersion: SchemaVersion,
		Version:       Version,
		Checks:        checks,
	}

	for _, c := range rep.Checks {
		if c.Skipped {
			continue
		}
		switch c.Severity {
		case SeverityPass:
			rep.PassCount++
		case SeverityWarn:
			rep.WarnCount++
		default:
			rep.FailCount++
		}
	}
	rep.Passed = rep.FailCount == 0
	return rep
}

// FormatText renders a deterministic, human-readable summary of rep without
// echoing any secret material.
func FormatText(rep *Report) string {
	if rep == nil {
		rep = &Report{
			SchemaVersion: SchemaVersion,
			Version:       Version,
			Passed:        true,
		}
	}
	schema := rep.SchemaVersion
	if schema == "" {
		schema = SchemaVersion
	}
	ver := rep.Version
	if ver == "" {
		ver = Version
	}
	status := "FAIL"
	if rep.Passed {
		status = "PASS"
	}
	skipCount := 0
	for _, c := range rep.Checks {
		if c.Skipped {
			skipCount++
		}
	}

	var b strings.Builder
	b.Grow(512)
	fmt.Fprintf(&b, "Ouroboros Doctor %s (%s) · %s · pass=%d warn=%d fail=%d skip=%d\n",
		ver, schema, status, rep.PassCount, rep.WarnCount, rep.FailCount, skipCount)
	for _, c := range rep.Checks {
		tag := "FAIL"
		switch {
		case c.Skipped:
			tag = "SKIP"
		case c.Severity == SeverityWarn:
			tag = "WARN"
		case c.Severity == SeverityPass && c.Passed:
			tag = "PASS"
		}
		fmt.Fprintf(&b, "  [%s] %s: %s\n", tag, c.Name, c.Detail)
	}
	return b.String()
}

// FormatJSON encodes rep as deterministic, pretty-printed JSON with a trailing newline.
func FormatJSON(rep *Report) []byte {
	var norm Report
	if rep == nil {
		norm = Report{
			SchemaVersion: SchemaVersion,
			Version:       Version,
			Passed:        true,
			Checks:        []Check{},
		}
	} else {
		norm = *rep
		if norm.SchemaVersion == "" {
			norm.SchemaVersion = SchemaVersion
		}
		if norm.Version == "" {
			norm.Version = Version
		}
		if norm.Checks == nil {
			norm.Checks = []Check{}
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(norm)
	return buf.Bytes()
}

func skippedCheck(name string) Check {
	return Check{
		Name:     name,
		Severity: SeverityPass,
		Passed:   true,
		Skipped:  true,
		Detail:   "not configured",
	}
}

func passCheck(name, detail string) Check {
	return Check{
		Name:     name,
		Severity: SeverityPass,
		Passed:   true,
		Detail:   detail,
	}
}

func warnCheck(name, detail string) Check {
	return Check{
		Name:     name,
		Severity: SeverityWarn,
		Passed:   true,
		Detail:   detail,
	}
}

func failCheck(name, detail string) Check {
	return Check{
		Name:     name,
		Severity: SeverityFail,
		Passed:   false,
		Detail:   detail,
	}
}

// Check 1: scenario_opsec
func runScenarioOpSec(rawPath string) Check {
	path := strings.TrimSpace(rawPath)
	if path == "" {
		return skippedCheck(checkScenarioOpSec)
	}
	raw, _, err := readHardenedRegularFile(path, scene.MaxConfigBytes, false)
	if err != nil {
		return failCheck(checkScenarioOpSec, fmt.Sprintf("read scenario: %v", err))
	}
	if !utf8.Valid(raw) {
		return failCheck(checkScenarioOpSec, "scenario file is not valid UTF-8")
	}
	w, err := scene.Compile(raw)
	if err != nil {
		return failCheck(checkScenarioOpSec, fmt.Sprintf("scene.Compile failed: %v", err))
	}

	// Scan both raw scenario JSON and decoded World strings so JSON unicode escapes
	// (e.g. \u0068elios) cannot bypass OpSec inspection.
	corpus := strings.ToLower(string(raw)) + "\n" + strings.ToLower(collectWorldStrings(w))
	hardLeaks := findOpSecMarkers(corpus, opsecHardForbidden)
	demoLeaks := findOpSecMarkers(corpus, opsecDemoMarkers)
	isBuiltinDemo := w.Version() == "helios-v1" &&
		w.Domain() == "helios-ops.internal" &&
		w.TokenPrefix() == "hlk"

	if len(hardLeaks) > 0 {
		leaks := append([]string(nil), hardLeaks...)
		if !isBuiltinDemo {
			leaks = append(leaks, demoLeaks...)
		}
		return failCheck(checkScenarioOpSec, fmt.Sprintf("forbidden OpSec marker(s) leaked in scenario: %s", strings.Join(leaks, ", ")))
	}
	if isBuiltinDemo {
		return warnCheck(checkScenarioOpSec, fmt.Sprintf("built-in default demo profile detected (version=%s domain=%s token_prefix=%s); replace with a custom enterprise scenario for production",
			w.Version(), w.Domain(), w.TokenPrefix()))
	}
	if len(demoLeaks) > 0 {
		return failCheck(checkScenarioOpSec, fmt.Sprintf("custom scenario leaks default demo OpSec marker(s): %s", strings.Join(demoLeaks, ", ")))
	}
	return passCheck(checkScenarioOpSec, fmt.Sprintf("world=%s domain=%s token_prefix=%s services=%d lures=%d opsec=clean",
		w.ID(), w.Domain(), w.TokenPrefix(), len(w.Services()), len(w.CustomLures())))
}

func collectWorldStrings(w *scene.World) string {
	var b strings.Builder
	writeField := func(s string) {
		if s != "" {
			b.WriteString(s)
			b.WriteByte('\n')
		}
	}
	writeField(w.Version())
	writeField(w.Product())
	writeField(w.Org())
	writeField(w.Domain())
	writeField(w.ServerHeader())
	writeField(w.TokenPrefix())
	writeField(w.CookieName())
	for _, h := range w.Hosts() {
		writeField(h)
	}
	for _, r := range w.Regions() {
		writeField(r)
	}
	for _, t := range w.Tiers() {
		writeField(t)
	}
	for _, svc := range w.Services() {
		writeField(svc.Slug)
		writeField(svc.Name)
		writeField(svc.Owner)
		writeField(svc.Summary)
	}
	for _, acc := range w.LureAccounts() {
		writeField(acc.Username)
		writeField(acc.Role)
		writeField(acc.Scope)
	}
	for _, lure := range w.CustomLures() {
		writeField(lure.Path)
		writeField(lure.ContentType)
		writeField(lure.BodyTemplate)
		writeField(lure.Category)
	}
	return b.String()
}

func findOpSecMarkers(haystackLower string, markers []string) []string {
	var found []string
	for _, marker := range markers {
		if strings.Contains(haystackLower, marker) {
			found = append(found, marker)
		}
	}
	return found
}

// Check 2: console_key_perms
func runConsoleKeyPerms(rawPath string) (Check, []byte) {
	path := strings.TrimSpace(rawPath)
	if path == "" {
		return skippedCheck(checkConsoleKeyPerms), nil
	}
	raw, perm, err := readHardenedRegularFile(path, maxConsoleKeyFileBytes, true)
	if err != nil {
		return failCheck(checkConsoleKeyPerms, err.Error()), nil
	}
	defer clear(raw)

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < minConsoleKeyBytes || len(trimmed) > maxConsoleKeyBytes {
		return failCheck(checkConsoleKeyPerms, fmt.Sprintf("console key length must be %d..%d bytes, got %d",
			minConsoleKeyBytes, maxConsoleKeyBytes, len(trimmed))), nil
	}
	for _, c := range trimmed {
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return failCheck(checkConsoleKeyPerms, "console key contains disallowed character; expected [A-Za-z0-9_-]"), nil
		}
	}
	keyCopy := make([]byte, len(trimmed))
	copy(keyCopy, trimmed)
	return passCheck(checkConsoleKeyPerms, fmt.Sprintf("mode=%04o key_bytes=%d charset=url-safe", perm, len(keyCopy))), keyCopy
}

// Check 3: federation_key_perms
func runFederationKeyPerms(rawPath string) Check {
	path := strings.TrimSpace(rawPath)
	if path == "" {
		return skippedCheck(checkFederationKeyPerms)
	}
	key, err := federation.LoadKeyFile(path)
	if err != nil {
		return failCheck(checkFederationKeyPerms, err.Error())
	}
	defer clear(key)
	return passCheck(checkFederationKeyPerms, fmt.Sprintf("owner-only permissions verified; key_bytes=%d", len(key)))
}

// Check 4: tls_cert_audit
func runTLSCertAudit(rawCertPath, rawKeyPath string, now time.Time) Check {
	certPath := strings.TrimSpace(rawCertPath)
	keyPath := strings.TrimSpace(rawKeyPath)
	if certPath == "" && keyPath == "" {
		return skippedCheck(checkTLSCertAudit)
	}
	if certPath == "" || keyPath == "" {
		return failCheck(checkTLSCertAudit, "tls_cert and tls_key must both be provided together")
	}

	cert, err := tlsfp.LoadCertFiles(certPath, keyPath)
	if err != nil {
		return failCheck(checkTLSCertAudit, err.Error())
	}
	leaf := cert.Leaf
	if leaf == nil {
		if len(cert.Certificate) == 0 {
			return failCheck(checkTLSCertAudit, "TLS certificate bundle contains no leaf certificate")
		}
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return failCheck(checkTLSCertAudit, fmt.Sprintf("parse leaf X.509 certificate: %v", err))
		}
	}

	var failReasons []string
	if now.Before(leaf.NotBefore) {
		failReasons = append(failReasons, fmt.Sprintf("certificate not yet valid (not_before=%s)", leaf.NotBefore.UTC().Format(time.RFC3339)))
	}
	if !now.Before(leaf.NotAfter) {
		failReasons = append(failReasons, fmt.Sprintf("certificate expired (not_after=%s)", leaf.NotAfter.UTC().Format(time.RFC3339)))
	}

	metaCorpus := strings.ToLower(collectCertOpSecMetadata(leaf))
	if leaks := findOpSecMarkers(metaCorpus, opsecAllMarkers); len(leaks) > 0 {
		failReasons = append(failReasons, fmt.Sprintf("certificate metadata leaks OpSec marker(s): %s", strings.Join(leaks, ", ")))
	}
	if len(failReasons) > 0 {
		return failCheck(checkTLSCertAudit, strings.Join(failReasons, "; "))
	}

	cn := leaf.Subject.CommonName
	if cn == "" {
		cn = "<none>"
	}
	remaining := leaf.NotAfter.Sub(now)
	remStr := formatRemainingDuration(remaining)
	if remaining <= DefaultCertWarnWindow {
		return warnCheck(checkTLSCertAudit, fmt.Sprintf("certificate expires within %s (expires_in=%s cn=%s dns_sans=%d)",
			DefaultCertWarnWindow, remStr, cn, len(leaf.DNSNames)))
	}
	return passCheck(checkTLSCertAudit, fmt.Sprintf("valid (expires_in=%s cn=%s dns_sans=%d opsec=clean)",
		remStr, cn, len(leaf.DNSNames)))
}

func collectCertOpSecMetadata(leaf *x509.Certificate) string {
	var b strings.Builder
	writeAll := func(items ...string) {
		for _, s := range items {
			if s != "" {
				b.WriteString(s)
				b.WriteByte('\n')
			}
		}
	}
	writeAll(leaf.Subject.CommonName)
	writeAll(leaf.Subject.Organization...)
	writeAll(leaf.Subject.OrganizationalUnit...)
	writeAll(leaf.Issuer.CommonName)
	writeAll(leaf.Issuer.Organization...)
	writeAll(leaf.Issuer.OrganizationalUnit...)
	writeAll(leaf.DNSNames...)
	return b.String()
}

func formatRemainingDuration(d time.Duration) string {
	if d >= time.Second {
		return d.Truncate(time.Second).String()
	}
	return d.Truncate(time.Millisecond).String()
}

// Check 5: edge_policy_audit
func runEdgePolicyAudit(rawPlanPath string) Check {
	planPath := strings.TrimSpace(rawPlanPath)
	if planPath == "" {
		return skippedCheck(checkEdgePolicyAudit)
	}
	pol, err := edge.LoadPolicyFile(planPath)
	if err != nil {
		return failCheck(checkEdgePolicyAudit, err.Error())
	}
	detail := fmt.Sprintf("schema=%s virtual_patches=%d shadow_diverts=%d allowlist=%d quarantined_skipped=%d",
		pol.SchemaVersion, len(pol.VirtualPatches), len(pol.ShadowDiverts), len(pol.Allowlist), pol.QuarantinedSkipped)
	if pol.TokenPrefix != "" {
		detail += " token_prefix=" + pol.TokenPrefix
	}
	return passCheck(checkEdgePolicyAudit, detail)
}

// Check 6: bridge_bundle_preflight
func runBridgeBundlePreflight(rawBundleDir string, now time.Time) Check {
	dir := strings.TrimSpace(rawBundleDir)
	if dir == "" {
		return skippedCheck(checkBridgeBundlePreflight)
	}
	rep, err := bridge.PreflightDir(dir, bridge.PreflightOptions{
		PolicyValidator: func(raw []byte) (int, int, string, error) {
			pol, err := edge.LoadPolicyBytes(raw)
			if err != nil {
				return 0, 0, "", err
			}
			return len(pol.VirtualPatches), len(pol.ShadowDiverts), pol.TokenPrefix, nil
		},
		Now: now,
	})
	if err != nil {
		return failCheck(checkBridgeBundlePreflight, err.Error())
	}
	if rep == nil {
		return failCheck(checkBridgeBundlePreflight, "bridge preflight returned empty report")
	}

	passedChecks := 0
	for _, c := range rep.Checks {
		if c.Passed {
			passedChecks++
		}
	}
	totalChecks := len(rep.Checks)
	if !rep.Passed || totalChecks == 0 || passedChecks != totalChecks {
		errSummary := strings.Join(rep.Errors, "; ")
		if errSummary == "" {
			errSummary = "one or more preflight gates failed"
		}
		return failCheck(checkBridgeBundlePreflight, fmt.Sprintf("%d/%d preflight checks passed: %s",
			passedChecks, totalChecks, errSummary))
	}
	return passCheck(checkBridgeBundlePreflight, fmt.Sprintf("%d/%d preflight checks passed (world=%s token_prefix=%s virtual_patches=%d shadow_diverts=%d)",
		passedChecks, totalChecks, rep.WorldID, rep.TokenPrefix, rep.VirtualPatches, rep.ShadowDiverts))
}

// Check 7: live_console_probe
func runLiveConsoleProbe(
	ctx context.Context,
	rawURL string,
	rawConsoleKeyFile string,
	consoleKey []byte,
	consoleKeyCheck Check,
	expectedFamilies int,
	baseClient *http.Client,
) Check {
	trimmedURL := strings.TrimSpace(rawURL)
	if trimmedURL == "" {
		return skippedCheck(checkLiveConsoleProbe)
	}

	scheme, authority, err := parseLoopbackConsoleBase(trimmedURL)
	if err != nil {
		return failCheck(checkLiveConsoleProbe, err.Error())
	}

	if strings.TrimSpace(rawConsoleKeyFile) == "" {
		return failCheck(checkLiveConsoleProbe, "live_console_probe requires ConsoleKeyFile")
	}
	if !consoleKeyCheck.Passed || consoleKeyCheck.Skipped || len(consoleKey) == 0 {
		return failCheck(checkLiveConsoleProbe, "live_console_probe requires a valid ConsoleKeyFile (console_key_perms failed)")
	}

	timeout := DefaultProbeTimeout
	var client http.Client
	if baseClient != nil {
		client = *baseClient
		if client.Timeout > 0 {
			timeout = client.Timeout
		}
	} else {
		var tr *http.Transport
		if def, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = def.Clone()
		} else {
			tr = &http.Transport{}
		}
		// Never forward loopback Console Bearer credentials through environment HTTP proxies.
		tr.Proxy = nil
		client = http.Client{
			Transport: tr,
			Timeout:   timeout,
		}
		defer tr.CloseIdleConnections()
	}
	client.Timeout = timeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	metricsURL := scheme + "://" + authority + "/control/metrics"

	// Probe A: authenticated /control/metrics exposition verification.
	reqA, err := http.NewRequestWithContext(probeCtx, http.MethodGet, metricsURL, nil)
	if err != nil {
		return failCheck(checkLiveConsoleProbe, fmt.Sprintf("build metrics probe request: %v", err))
	}
	reqA.Header.Set("Authorization", "Bearer "+string(consoleKey))

	respA, err := client.Do(reqA)
	if err != nil {
		return failCheck(checkLiveConsoleProbe, fmt.Sprintf("metrics probe failed: %s", redactSecret(err.Error(), consoleKey)))
	}
	bodyA, readErr := readBoundedAndClose(respA.Body, maxMetricsProbeBytes)
	if respA.StatusCode != http.StatusOK {
		return failCheck(checkLiveConsoleProbe, fmt.Sprintf("metrics probe returned HTTP %d (expected 200 OK)", respA.StatusCode))
	}
	if readErr != nil {
		return failCheck(checkLiveConsoleProbe, fmt.Sprintf("read metrics probe body: %v", readErr))
	}
	if responseLeaksSecret(bodyA, respA.Header, consoleKey) {
		return failCheck(checkLiveConsoleProbe, "metrics response leaked console bearer key")
	}

	helpCount, typeCount, parseErr := countPrometheusFamilies(bodyA)
	if parseErr != nil {
		return failCheck(checkLiveConsoleProbe, parseErr.Error())
	}
	if helpCount != expectedFamilies || typeCount != expectedFamilies {
		return failCheck(checkLiveConsoleProbe, fmt.Sprintf("metrics family count mismatch: help=%d type=%d (expected %d)",
			helpCount, typeCount, expectedFamilies))
	}

	// Probe B: spoofed Host header must be rejected with 421 Misdirected Request (StrictAuthority).
	reqB, err := http.NewRequestWithContext(probeCtx, http.MethodGet, metricsURL, nil)
	if err != nil {
		return failCheck(checkLiveConsoleProbe, fmt.Sprintf("build StrictAuthority probe request: %v", err))
	}
	reqB.Host = spoofedAuthorityHost

	respB, err := client.Do(reqB)
	if err != nil {
		return failCheck(checkLiveConsoleProbe, fmt.Sprintf("StrictAuthority probe failed: %s", redactSecret(err.Error(), consoleKey)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(respB.Body, 4096))
	_ = respB.Body.Close()

	if respB.StatusCode != http.StatusMisdirectedRequest {
		return failCheck(checkLiveConsoleProbe, fmt.Sprintf("StrictAuthority probe (Host: %s) returned HTTP %d (expected 421 Misdirected Request)",
			spoofedAuthorityHost, respB.StatusCode))
	}

	return passCheck(checkLiveConsoleProbe, fmt.Sprintf("metrics=200 families=%d/%d body=%dB strict_authority=421 target=%s",
		helpCount, typeCount, len(bodyA), authority))
}

// Check 8 (optional): signed_bundle_audit
func runSignedBundleAudit(rawBundlePath, rawKeyPath string, now time.Time) Check {
	bundlePath := strings.TrimSpace(rawBundlePath)
	keyPath := strings.TrimSpace(rawKeyPath)
	if bundlePath == "" || keyPath == "" {
		return failCheck(checkSignedBundleAudit, "bundle_file and bundle_key_file must both be provided together")
	}

	key, err := bundle.LoadKeyFile(keyPath)
	if err != nil {
		return failCheck(checkSignedBundleAudit, fmt.Sprintf("load bundle key: %v", err))
	}
	defer clear(key)

	raw, err := bundle.ReadFile(bundlePath)
	if err != nil {
		return failCheck(checkSignedBundleAudit, fmt.Sprintf("read signed bundle: %s", redactSecret(err.Error(), key)))
	}

	verified, err := bundle.Verify(raw, bundle.VerifyOptions{
		Key: key,
		Now: now,
	})
	if err != nil {
		return failCheck(checkSignedBundleAudit, fmt.Sprintf("verify signed bundle: %s", redactSecret(err.Error(), key)))
	}

	pol, err := edge.LoadPolicyBytes(verified.PolicyBytes)
	if err != nil {
		return failCheck(checkSignedBundleAudit, fmt.Sprintf("invalid bundle policy payload: %s", redactSecret(err.Error(), key)))
	}

	scenarioVerified := false
	if len(verified.ScenarioBytes) > 0 {
		if _, err := scene.Compile(verified.ScenarioBytes); err != nil {
			return failCheck(checkSignedBundleAudit, fmt.Sprintf("invalid bundle scenario payload: %s", redactSecret(err.Error(), key)))
		}
		scenarioVerified = true
	}

	b := verified.Bundle
	meta := fmt.Sprintf("bundle_id=%s revision=%d key_id=%s issuer=%s virtual_patches=%d shadow_diverts=%d",
		b.BundleID, b.Revision, b.KeyID, b.Issuer, len(pol.VirtualPatches), len(pol.ShadowDiverts))
	if scenarioVerified {
		meta += " scenario=verified"
	}

	if verified.HasExpiry {
		remaining := verified.ExpiresAt.Sub(now)
		displayRem := remaining
		if displayRem < 0 {
			displayRem = 0
		}
		remStr := formatRemainingDuration(displayRem)
		if remaining < DefaultBundleWarnWindow {
			return warnCheck(checkSignedBundleAudit, redactSecret(fmt.Sprintf("bundle expires within %s; rotate soon (expires_in=%s %s)",
				DefaultBundleWarnWindow, remStr, meta), key))
		}
		return passCheck(checkSignedBundleAudit, redactSecret(fmt.Sprintf("valid (expires_in=%s %s)", remStr, meta), key))
	}

	return passCheck(checkSignedBundleAudit, redactSecret(fmt.Sprintf("valid (expires=never %s)", meta), key))
}

func parseLoopbackConsoleBase(rawURL string) (scheme, authority string, err error) {
	if strings.Contains(rawURL, "?") {
		return "", "", errors.New("live console URL must not contain query parameters")
	}
	if strings.Contains(rawURL, "#") {
		return "", "", errors.New("live console URL must not contain a fragment")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", "", fmt.Errorf("invalid live console URL: %w", err)
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", fmt.Errorf("unsupported live console URL scheme %q (must be http or https)", u.Scheme)
	}
	if u.Opaque != "" {
		return "", "", errors.New("live console URL must not be opaque")
	}
	if u.User != nil {
		return "", "", errors.New("live console URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", "", errors.New("live console URL must not contain query parameters")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return "", "", errors.New("live console URL must not contain a fragment")
	}
	if u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return "", "", fmt.Errorf("live console URL must not contain non-root path %q", u.Path)
	}
	if u.Host == "" {
		return "", "", errors.New("live console URL missing host")
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", "", errors.New("live console URL has empty port")
	}

	host := u.Hostname()
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", "", fmt.Errorf("live console host %q must be a numeric loopback IP (hostnames rejected to prevent SSRF/DNS rebinding)", host)
	}
	if strings.HasPrefix(u.Host, "[") && !addr.Is6() {
		return "", "", fmt.Errorf("live console host %q has invalid bracketed IPv4 syntax", u.Host)
	}
	if addr.Zone() != "" || addr.Is4In6() || !addr.IsLoopback() {
		return "", "", fmt.Errorf("live console IP %q is not a pure loopback address (127.0.0.0/8 or ::1)", host)
	}

	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
			return "", "", fmt.Errorf("live console URL has invalid port %q", port)
		}
		authority = net.JoinHostPort(addr.String(), port)
	} else if addr.Is6() {
		authority = "[" + addr.String() + "]"
	} else {
		authority = addr.String()
	}
	return scheme, authority, nil
}

func readBoundedAndClose(rc io.ReadCloser, maxBytes int64) ([]byte, error) {
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeds %d byte limit", maxBytes)
	}
	return data, nil
}

func responseLeaksSecret(body []byte, headers http.Header, secret []byte) bool {
	if len(secret) == 0 {
		return false
	}
	if bytes.Contains(body, secret) {
		return true
	}
	secStr := string(secret)
	for _, vals := range headers {
		for _, v := range vals {
			if strings.Contains(v, secStr) {
				return true
			}
		}
	}
	return false
}

func redactSecret(s string, secret []byte) string {
	if len(secret) == 0 {
		return s
	}
	return strings.ReplaceAll(s, string(secret), "[REDACTED]")
}

func countPrometheusFamilies(body []byte) (int, int, error) {
	if len(body) == 0 {
		return 0, 0, errors.New("metrics response body is empty")
	}
	if !utf8.Valid(body) {
		return 0, 0, errors.New("metrics response body is not valid UTF-8")
	}

	helpNames := make(map[string]struct{}, DefaultExpectedMetricFamilies)
	typeNames := make(map[string]struct{}, DefaultExpectedMetricFamilies)
	helpCount := 0
	typeCount := 0

	text := string(body)
	for len(text) > 0 {
		var line string
		if idx := strings.IndexByte(text, '\n'); idx >= 0 {
			line = text[:idx]
			text = text[idx+1:]
		} else {
			line = text
			text = ""
		}
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "# HELP "):
			rest := strings.TrimPrefix(line, "# HELP ")
			name, desc, ok := strings.Cut(rest, " ")
			if !ok || name == "" || strings.TrimSpace(desc) == "" {
				return 0, 0, errors.New("malformed # HELP line in metrics output")
			}
			if _, dup := helpNames[name]; dup {
				return 0, 0, fmt.Errorf("duplicate # HELP family %q", name)
			}
			helpNames[name] = struct{}{}
			helpCount++
		case strings.HasPrefix(line, "# TYPE "):
			rest := strings.TrimPrefix(line, "# TYPE ")
			name, typ, ok := strings.Cut(rest, " ")
			if !ok || name == "" || strings.TrimSpace(typ) == "" {
				return 0, 0, errors.New("malformed # TYPE line in metrics output")
			}
			if _, dup := typeNames[name]; dup {
				return 0, 0, fmt.Errorf("duplicate # TYPE family %q", name)
			}
			typeNames[name] = struct{}{}
			typeCount++
		}
	}

	if helpCount == typeCount {
		for name := range helpNames {
			if _, ok := typeNames[name]; !ok {
				return helpCount, typeCount, fmt.Errorf("# HELP family %q has no matching # TYPE", name)
			}
		}
	}
	return helpCount, typeCount, nil
}

func readHardenedRegularFile(path string, maxBytes int64, requireOwnerOnly bool) ([]byte, os.FileMode, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, 0, errors.New("symlinks are not allowed")
	}
	if !linfo.Mode().IsRegular() {
		return nil, 0, errors.New("path is not a regular file")
	}
	if linfo.Size() == 0 {
		return nil, 0, errors.New("file is empty")
	}
	if linfo.Size() > maxBytes {
		return nil, 0, fmt.Errorf("file size %d exceeds max limit of %d bytes", linfo.Size(), maxBytes)
	}
	if requireOwnerOnly && runtime.GOOS != "windows" && linfo.Mode().Perm()&0o077 != 0 {
		return nil, linfo.Mode().Perm(), fmt.Errorf("permissions %04o are too permissive; require owner-only (0600)", linfo.Mode().Perm())
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !os.SameFile(linfo, finfo) {
		return nil, 0, errors.New("file changed concurrently during open")
	}
	if !finfo.Mode().IsRegular() {
		return nil, 0, errors.New("opened path is not a regular file")
	}
	if finfo.Size() == 0 {
		return nil, 0, errors.New("file is empty")
	}
	if finfo.Size() > maxBytes {
		return nil, 0, fmt.Errorf("file size %d exceeds max limit of %d bytes", finfo.Size(), maxBytes)
	}
	if requireOwnerOnly && runtime.GOOS != "windows" && finfo.Mode().Perm()&0o077 != 0 {
		return nil, finfo.Mode().Perm(), fmt.Errorf("permissions %04o are too permissive; require owner-only (0600)", finfo.Mode().Perm())
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, 0, err
	}
	if len(raw) == 0 {
		return nil, 0, errors.New("file is empty")
	}
	if int64(len(raw)) > maxBytes {
		clear(raw)
		return nil, 0, fmt.Errorf("file exceeds max limit of %d bytes", maxBytes)
	}
	return raw, finfo.Mode().Perm(), nil
}
