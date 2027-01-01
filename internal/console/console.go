// Package console is the operator-only, read-only observer console. It runs on
// a dedicated loopback listener with Bearer auth, strict CSP, Same-Origin
// validation, ETag/304 responses, edge verdict/token verification queries, and
// zero mutation endpoints.
package console

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/replay"
)

const (
	maxVerifyTokenBodyBytes = 4096
	defaultStreamKeepalive  = 15 * time.Second
)

//go:embed page.html
var page []byte

//go:embed style.css
var style []byte

//go:embed app.js
var script []byte

type initData struct {
	Example replay.Example `json:"example"`
	Target  string         `json:"target"`
	Build   string         `json:"build"`
}

// Document renders the self-contained observer HTML shell with the offline
// 16-step ARTEX replay embedded. It never embeds credentials or live traffic.
func Document(target, build string) ([]byte, error) {
	demo, err := replay.Build()
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(initData{Example: demo, Target: target, Build: build})
	if err != nil {
		return nil, err
	}
	b := bytes.Replace(page, []byte("@@STYLE@@"), style, 1)
	b = bytes.Replace(b, []byte("@@SCRIPT@@"), script, 1)
	b = bytes.Replace(b, []byte("@@DATA@@"), data, 1)
	return b, nil
}

type Console struct {
	store                   *engine.Store
	hash                    [32]byte
	build                   string
	html                    []byte
	policy                  string
	keepalive               atomic.Int64
	graphLimiter            fixedWindowLimiter
	taxiiLimiter            fixedWindowLimiter
	timelineLimiter         fixedWindowLimiter
	evidenceLimiter         fixedWindowLimiter
	mitigationLimiter       fixedWindowLimiter
	profilesLimiter         fixedWindowLimiter
	sarifLimiter            fixedWindowLimiter
	navigatorLimiter        fixedWindowLimiter
	clusterProvider         atomic.Pointer[ClusterProvider]
	siemProvider            atomic.Pointer[SIEMStatsProvider]
	evidenceBundlesExported atomic.Uint64
	mitigationExports       atomic.Uint64
	sarifExports            atomic.Uint64
	evidenceMu              sync.RWMutex
	evidenceKey             []byte
	evidenceKeyID           string
}

func New(s *engine.Store, target, key, build string) (*Console, error) {
	if s == nil || len(key) < 32 || len(key) > 128 || strings.ContainsAny(key, " \t\n\r") {
		return nil, errors.New("invalid console configuration")
	}
	b, err := Document(target, build)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(script)
	csp := "default-src 'none'; connect-src 'self'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
	c := &Console{
		store:  s,
		hash:   sha256.Sum256([]byte("Bearer " + key)),
		build:  build,
		html:   b,
		policy: csp,
	}
	c.keepalive.Store(int64(defaultStreamKeepalive))
	c.graphLimiter.configure(defaultAttackGraphRateLimit, defaultAttackGraphRateWindow)
	c.taxiiLimiter.configure(defaultTAXII2RateLimit, defaultTAXII2RateWindow)
	c.timelineLimiter.configure(defaultTimelineRateLimit, defaultTimelineRateWindow)
	c.evidenceLimiter.configure(defaultEvidenceRateLimit, defaultEvidenceRateWindow)
	c.mitigationLimiter.configure(defaultMitigationRateLimit, defaultMitigationRateWindow)
	c.profilesLimiter.configure(defaultAgentProfilesRateLimit, defaultAgentProfilesRateWindow)
	c.sarifLimiter.configure(defaultSARIFRateLimit, defaultSARIFRateWindow)
	c.navigatorLimiter.configure(defaultAttackNavigatorRateLimit, defaultAttackNavigatorRateWindow)
	return c, nil
}

// SetStreamKeepalive configures the SSE keepalive comment interval for
// /control/verdicts/stream. Non-positive values clamp to 15s.
func (c *Console) SetStreamKeepalive(d time.Duration) {
	if d <= 0 {
		d = defaultStreamKeepalive
	}
	c.keepalive.Store(int64(d))
}

// SetAttackGraphRateLimit configures the fixed-window rate limit for
// GET /control/attack-graph. Non-positive values clamp to defaults (120 req / 10s).
func (c *Console) SetAttackGraphRateLimit(limit int, window time.Duration) {
	c.graphLimiter.configure(limit, window)
}

// SetTAXII2RateLimit configures the fixed-window rate limit for
// /control/taxii2/* endpoints. Non-positive values clamp to defaults (120 req / 10s).
func (c *Console) SetTAXII2RateLimit(limit int, window time.Duration) {
	c.taxiiLimiter.configure(limit, window)
}

// SetTimelineRateLimit configures the fixed-window rate limit for
// GET /control/timeline. Non-positive values clamp to defaults (120 req / 10s).
func (c *Console) SetTimelineRateLimit(limit int, window time.Duration) {
	c.timelineLimiter.configure(limit, window)
}

func (c *Console) streamKeepalive() time.Duration {
	if ns := c.keepalive.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return defaultStreamKeepalive
}

// validator accepts a single ETag validator for the request being served.
func validator(h http.Header) string {
	if tags := h.Values("If-None-Match"); len(tags) == 1 {
		tag := strings.TrimPrefix(strings.TrimSpace(tags[0]), "W/")
		if len(tag) > 2 && tag[0] == '"' && tag[len(tag)-1] == '"' {
			return tag[1 : len(tag)-1]
		}
	}
	return ""
}

func (c *Console) authorize(w http.ResponseWriter, r *http.Request) bool {
	if origins := r.Header.Values("Origin"); len(origins) > 1 || (len(origins) == 1 && origins[0] != "http://"+r.Host) {
		w.WriteHeader(http.StatusForbidden)
		return false
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
		w.WriteHeader(http.StatusForbidden)
		return false
	}
	supplied := sha256.Sum256([]byte(r.Header.Get("Authorization")))
	if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(c.hash[:], supplied[:]) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="Ouroboros"`)
		w.WriteHeader(http.StatusUnauthorized)
		return false
	}
	return true
}

func (c *Console) handleVerdictStream(w http.ResponseWriter, r *http.Request) {
	if !c.authorize(w, r) {
		return
	}
	h := w.Header()
	ch, unsub, ok := c.store.SubscribeVerdicts()
	if !ok {
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":"subscriber_limit_reached"}`+"\n")
		return
	}
	defer unsub()

	initial, activeCampaigns := c.store.ActiveVerdicts()

	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.WriteHeader(http.StatusOK)

	readyPayload, _ := json.Marshal(struct {
		Status          string `json:"status"`
		ActiveCampaigns int    `json:"active_campaigns"`
	}{
		Status:          "streaming",
		ActiveCampaigns: activeCampaigns,
	})
	if _, err := fmt.Fprintf(w, "event: ready\ndata: %s\n\n", readyPayload); err != nil {
		return
	}
	for _, v := range initial {
		b, err := json.Marshal(v)
		if err != nil {
			continue
		}
		if _, err := fmt.Fprintf(w, "event: verdict\ndata: %s\n\n", b); err != nil {
			return
		}
	}
	_ = rc.Flush()

	ticker := time.NewTicker(c.streamKeepalive())
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case v, open := <-ch:
			if !open {
				return
			}
			b, err := json.Marshal(v)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: verdict\ndata: %s\n\n", b); err != nil {
				return
			}
			_ = rc.Flush()
		case <-ticker.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}

func (c *Console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "private, no-store")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", c.policy)

	if r.URL.Path == "/control/verify-token" {
		if r.Method != http.MethodPost {
			h.Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.IsAbs() || r.URL.RawPath != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !c.authorize(w, r) {
			return
		}
		if r.Body == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxVerifyTokenBodyBytes+1))
		if err != nil || len(raw) == 0 || len(raw) > maxVerifyTokenBodyBytes {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var req struct {
			Token string `json:"token"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, err := dec.Token(); err != io.EOF {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.Token) == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		res := c.store.VerifyToken(req.Token)
		h.Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(res)
		return
	}

	if r.URL.Path == "/control/incident-bundle.tar.gz" {
		c.handleIncidentBundle(w, r)
		return
	}

	if r.URL.Path == "/control/mitigations" {
		c.handleMitigations(w, r)
		return
	}

	if r.URL.Path == "/control/agent-profiles" {
		c.handleAgentProfiles(w, r)
		return
	}

	if r.URL.Path == "/control/export/sarif.json" {
		c.handleSARIFExport(w, r)
		return
	}

	if r.URL.Path == "/control/export/attack-navigator.json" {
		c.handleAttackNavigatorExport(w, r)
		return
	}

	if r.Method != http.MethodGet {
		h.Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	queryAllowed := r.URL.Path == "/control/signals" || r.URL.Path == "/control/verdict" || r.URL.Path == "/control/attack-graph" || r.URL.Path == "/control/timeline" || isTAXII2ObjectsPath(r.URL.Path)
	if r.URL.ForceQuery || (r.URL.RawQuery != "" && !queryAllowed) || r.URL.IsAbs() || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	switch r.URL.Path {
	case "/":
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(c.html)
	case "/control/verdicts/stream":
		c.handleVerdictStream(w, r)
	case "/control/metrics":
		c.handleMetrics(w, r)
	case "/control/attack-graph":
		c.handleAttackGraph(w, r)
	case "/control/timeline":
		c.handleTimeline(w, r)
	case "/control/cluster":
		c.handleCluster(w, r)
	case "/control/snapshot", "/control/signals", "/control/verdict",
		"/control/export/stix21", "/control/export/sigma", "/control/export/iocs.json", "/control/export/iocs.csv":
		if !c.authorize(w, r) {
			return
		}
		if r.URL.Path == "/control/verdict" {
			raw := r.URL.RawQuery
			if raw == "" || strings.Contains(raw, "&") || !strings.HasPrefix(raw, "ip=") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			q := r.URL.Query()
			if len(q) != 1 || len(q["ip"]) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			addr, err := netip.ParseAddr(q.Get("ip"))
			if err != nil || addr.Zone() != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			verdict := c.store.VerdictForIP(addr.Unmap().String())
			h.Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(verdict)
			return
		}
		prior := validator(r.Header)
		if r.URL.Path == "/control/export/stix21" {
			priorSnap := ""
			if strings.HasPrefix(prior, "stix-") {
				priorSnap = strings.TrimPrefix(prior, "stix-")
			}
			snap, snapStamp, changed := c.store.SnapshotSince(priorSnap)
			stixTag := "stix-" + snapStamp
			h.Set("ETag", `W/"`+stixTag+`"`)
			if !changed && prior == stixTag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			var bundle engine.STIXBundle
			if changed {
				bundle = engine.ExportSTIX21FromSnapshot(snap)
			} else {
				bundle = c.store.ExportSTIX21()
			}
			h.Set("Content-Type", engine.STIXMediaType)
			_ = json.NewEncoder(w).Encode(bundle)
			return
		}
		if r.URL.Path == "/control/export/sigma" {
			priorSnap := ""
			if strings.HasPrefix(prior, "sigma-") {
				priorSnap = strings.TrimPrefix(prior, "sigma-")
			}
			snap, snapStamp, changed := c.store.SnapshotSince(priorSnap)
			sigmaTag := "sigma-" + snapStamp
			h.Set("ETag", `W/"`+sigmaTag+`"`)
			if !changed && prior == sigmaTag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			var body []byte
			if changed {
				prefix := ""
				if c.store.World() != nil {
					prefix = c.store.World().TokenPrefix()
				}
				body = engine.ExportSigmaYAMLFromSnapshot(snap, prefix)
			} else {
				body = c.store.ExportSigmaYAML()
			}
			h.Set("Content-Type", engine.SigmaYAMLContentType)
			h.Set("Content-Disposition", `attachment; filename="ouroboros-sigma-rules.yml"`)
			_, _ = w.Write(body)
			return
		}
		if r.URL.Path == "/control/export/iocs.json" {
			priorSnap := ""
			if strings.HasPrefix(prior, "iocs-json-") {
				priorSnap = strings.TrimPrefix(prior, "iocs-json-")
			}
			snap, snapStamp, changed := c.store.SnapshotSince(priorSnap)
			iocTag := "iocs-json-" + snapStamp
			h.Set("ETag", `W/"`+iocTag+`"`)
			if !changed && prior == iocTag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			var body []byte
			if changed {
				body = engine.ExportIOCsJSONFromSnapshot(snap)
			} else {
				body = c.store.ExportIOCsJSON()
			}
			h.Set("Content-Type", engine.IOCJSONContentType)
			h.Set("Content-Disposition", `attachment; filename="ouroboros-iocs.json"`)
			_, _ = w.Write(body)
			return
		}
		if r.URL.Path == "/control/export/iocs.csv" {
			priorSnap := ""
			if strings.HasPrefix(prior, "iocs-csv-") {
				priorSnap = strings.TrimPrefix(prior, "iocs-csv-")
			}
			snap, snapStamp, changed := c.store.SnapshotSince(priorSnap)
			csvTag := "iocs-csv-" + snapStamp
			h.Set("ETag", `W/"`+csvTag+`"`)
			if !changed && prior == csvTag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			var body []byte
			if changed {
				body = engine.ExportIOCsCSVFromSnapshot(snap)
			} else {
				body = c.store.ExportIOCsCSV()
			}
			h.Set("Content-Type", engine.IOCCSVContentType)
			h.Set("Content-Disposition", `attachment; filename="ouroboros-iocs.csv"`)
			_, _ = w.Write(body)
			return
		}
		if r.URL.Path == "/control/signals" {
			var after uint64
			if raw := r.URL.RawQuery; raw != "" {
				n, err := strconv.ParseUint(strings.TrimPrefix(raw, "after="), 10, 64)
				if err != nil || raw != "after="+strconv.FormatUint(n, 10) {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				after = n
			}
			feed := c.store.SignalsAfter(after)
			stamp := fmt.Sprintf("signals-v2-%x-%x-%x", feed.Started.UnixNano(), after, feed.Latest)
			h.Set("ETag", `W/"`+stamp+`"`)
			if prior == stamp {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			h.Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(feed)
			return
		}
		snap, stamp, changed := c.store.SnapshotSince(prior)
		h.Set("ETag", `W/"`+stamp+`"`)
		if !changed {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		h.Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(snap)
	case "/favicon.ico":
		w.WriteHeader(http.StatusNoContent)
	default:
		if r.URL.Path == "/control/taxii2" || strings.HasPrefix(r.URL.Path, "/control/taxii2/") {
			c.handleTAXII2(w, r)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}
}
