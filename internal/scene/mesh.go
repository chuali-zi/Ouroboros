package scene

import (
	"crypto/sha256"
	"encoding/binary"
	"net"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxMeshHosts = 16

var (
	defaultMeshSubdomains = []string{"iam-fed", "vault-core", "deploy-ctrl", "git-ops", "ci-runner", "bkp-archive"}
	shortMeshSubdomains   = []string{"iam", "vlt", "dep", "git", "ci", "bkp"}
)

func buildMeshHosts(p Profile) []string {
	if len(p.Hosts) >= 2 {
		n := min(len(p.Hosts), MaxMeshHosts)
		return append([]string(nil), p.Hosts[:n]...)
	}
	if p.EnableOrgMesh {
		if hosts, ok := synthesizeSubdomains(defaultMeshSubdomains, p.Domain); ok {
			return hosts
		}
		if hosts, ok := synthesizeSubdomains(shortMeshSubdomains, p.Domain); ok {
			return hosts
		}
		return []string{p.Domain}
	}
	if len(p.Hosts) == 1 {
		return []string{p.Hosts[0]}
	}
	return []string{p.Domain}
}

func synthesizeSubdomains(labels []string, domain string) ([]string, bool) {
	out := make([]string, 0, len(labels))
	for _, sub := range labels {
		cand := sub + "." + domain
		if len(cand) > 96 || !validDomain(cand) {
			return nil, false
		}
		out = append(out, cand)
	}
	return out, true
}

// OrgMeshEnabled reports whether the compiled scenario exposes a multi-host
// organizational mesh topology (>= 2 distinct hosts).
func (w *World) OrgMeshEnabled() bool {
	return len(w.meshHosts) >= 2
}

// MeshHosts returns a copy of the scenario's precomputed finite host topology.
func (w *World) MeshHosts() []string {
	return append([]string(nil), w.meshHosts...)
}

func (w *World) meshPermutation(campaignID string) (perm [MaxMeshHosts]uint8, stride int, n int) {
	n = len(w.meshHosts)
	if n == 0 {
		return perm, 0, 0
	}
	if n > MaxMeshHosts {
		n = MaxMeshHosts
	}
	for i := 0; i < n; i++ {
		perm[i] = uint8(i)
	}
	if n <= 1 {
		return perm, 0, n
	}

	h := sha256.New()
	var seedBuf [4]byte
	binary.BigEndian.PutUint32(seedBuf[:], w.profile.Seed)
	h.Write(seedBuf[:])
	h.Write([]byte("|orgmesh|"))
	h.Write([]byte(campaignID))
	var digest [32]byte
	h.Sum(digest[:0])

	// Deterministic Fisher-Yates shuffle over [MaxMeshHosts]uint8 using digest[0..14].
	for i := n - 1; i > 0; i-- {
		j := int(digest[n-1-i]) % (i + 1)
		perm[i], perm[j] = perm[j], perm[i]
	}

	// For n > 2, stride in [1, n-2] algebraically ensures (1 + stride) % n != 0,
	// so idx(d) = (d + (d/n)*stride) % n never repeats adjacent hosts across cycle boundaries.
	if n > 2 {
		stride = 1 + int(digest[15])%(n-2)
	}
	return perm, stride, n
}

// MeshOrder returns the campaign-specific permuted order of organizational mesh hosts.
func (w *World) MeshOrder(campaignID string) []string {
	perm, _, n := w.meshPermutation(campaignID)
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = w.meshHosts[perm[i]]
	}
	return out
}

// MeshHost selects the deterministic organizational mesh host for (campaignID, depth)
// using a zero-allocation stack permutation with anti-repeat cycle striding.
func (w *World) MeshHost(campaignID string, depth int) string {
	if len(w.meshHosts) == 0 {
		return w.profile.Domain
	}
	if len(w.meshHosts) == 1 {
		return w.meshHosts[0]
	}
	if depth < 0 {
		depth = 0
	}
	perm, stride, n := w.meshPermutation(campaignID)
	idx := (depth + (depth/n)*stride) % n
	return w.meshHosts[perm[idx]]
}

// NormalizeVHost canonicalizes an HTTP Host header by trimming whitespace,
// stripping any port, lowercasing, stripping a trailing dot, rejecting control
// characters, and enforcing the 96-byte upper bound.
func NormalizeVHost(rawHost string) string {
	s := strings.TrimSpace(rawHost)
	if s == "" || !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || unicode.IsSpace(r) {
			return ""
		}
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" || len(s) > 96 {
		return ""
	}
	return s
}
