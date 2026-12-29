// Package console is the operator-only, read-only observer console. It runs on
// a dedicated loopback listener with Bearer auth, strict CSP, Same-Origin
// validation, ETag/304 responses, and zero mutation endpoints.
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
	"net/http"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/replay"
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
// 14-step ARTEX replay embedded. It never embeds credentials or live traffic.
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
	store  *engine.Store
	hash   [32]byte
	html   []byte
	policy string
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
	return &Console{
		store:  s,
		hash:   sha256.Sum256([]byte("Bearer " + key)),
		html:   b,
		policy: csp,
	}, nil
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

func (c *Console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "private, no-store")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", c.policy)

	if r.Method != http.MethodGet {
		h.Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.ForceQuery || (r.URL.RawQuery != "" && r.URL.Path != "/control/signals") || r.URL.IsAbs() || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	switch r.URL.Path {
	case "/":
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(c.html)
	case "/control/snapshot", "/control/signals":
		if origins := r.Header.Values("Origin"); len(origins) > 1 || (len(origins) == 1 && origins[0] != "http://"+r.Host) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		supplied := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(c.hash[:], supplied[:]) != 1 {
			h.Set("WWW-Authenticate", `Bearer realm="Ouroboros"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		prior := validator(r.Header)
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
		w.WriteHeader(http.StatusNotFound)
	}
}
