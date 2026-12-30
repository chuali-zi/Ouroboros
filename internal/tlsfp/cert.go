package tlsfp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"
)

// MaxCertFileBytes bounds PEM certificate and private key files read by
// LoadCertFiles (256 KiB).
const MaxCertFileBytes = 256 << 10

const (
	ephemeralCertOrg      = "Internal Services"
	ephemeralDefaultCN    = "localhost"
	ephemeralCertDuration = 24 * time.Hour
)

// GenerateEphemeralCert generates an in-memory self-signed ECDSA P-256 TLS
// server certificate valid for 24 hours.
//
// The certificate uses Organization "Internal Services" and CommonName domain
// (falling back to "localhost" when empty), with deduplicated SAN entries
// covering domain, dnsNames, 127.0.0.1, and ::1.
func GenerateEphemeralCert(domain string, dnsNames []string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsfp: generate ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsfp: generate serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}

	cn := strings.TrimSpace(domain)
	if cn == "" {
		cn = ephemeralDefaultCN
	}

	var (
		sanDNS []string
		sanIPs []net.IP
	)
	seenDNS := make(map[string]struct{}, len(dnsNames)+1)
	seenIP := make(map[netip.Addr]struct{}, 4)

	addHost := func(raw string) {
		h := strings.TrimSpace(raw)
		if h == "" {
			return
		}
		candidate := h
		if len(candidate) >= 2 && candidate[0] == '[' && candidate[len(candidate)-1] == ']' {
			candidate = candidate[1 : len(candidate)-1]
		}
		if addr, err := netip.ParseAddr(candidate); err == nil {
			addr = addr.Unmap()
			if _, ok := seenIP[addr]; ok {
				return
			}
			seenIP[addr] = struct{}{}
			if addr.Is4() {
				b := addr.As4()
				sanIPs = append(sanIPs, net.IP(b[:]))
			} else {
				b := addr.As16()
				sanIPs = append(sanIPs, net.IP(b[:]))
			}
			return
		}
		lower := strings.ToLower(h)
		if _, ok := seenDNS[lower]; ok {
			return
		}
		seenDNS[lower] = struct{}{}
		sanDNS = append(sanDNS, lower)
	}

	addHost(cn)
	for _, name := range dnsNames {
		addHost(name)
	}
	addHost("127.0.0.1")
	addHost("::1")

	notBefore := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	notAfter := notBefore.Add(ephemeralCertDuration)

	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{ephemeralCertOrg},
			CommonName:   cn,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              sanDNS,
		IPAddresses:           sanIPs,
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsfp: create certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsfp: parse generated certificate: %w", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

// LoadCertFiles loads a PEM-encoded TLS certificate and private key pair from
// disk with strict security checks:
//   - refuses symlinks (Lstat) and non-regular files
//   - bounds file sizes to MaxCertFileBytes (256 KiB)
//   - guards against TOCTOU swaps using Open + Stat + os.SameFile
//   - enforces strict private key permissions (Perm()&0077 == 0) on non-Windows OSes
func LoadCertFiles(certPath, keyPath string) (tls.Certificate, error) {
	certPEM, err := readHardenedFile(certPath, false)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsfp: load cert: %w", err)
	}
	keyPEM, err := readHardenedFile(keyPath, true)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsfp: load key: %w", err)
	}
	defer clear(keyPEM)

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tlsfp: parse keypair: %w", err)
	}
	if len(cert.Certificate) > 0 && cert.Leaf == nil {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			cert.Leaf = leaf
		}
	}
	return cert, nil
}

func readHardenedFile(path string, requirePrivateMode bool) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("empty file path")
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("symlinks are not allowed")
	}
	if !linfo.Mode().IsRegular() {
		return nil, errors.New("path is not a regular file")
	}
	if linfo.Size() == 0 {
		return nil, errors.New("file is empty")
	}
	if linfo.Size() > MaxCertFileBytes {
		return nil, fmt.Errorf("file exceeds max size of %d bytes", MaxCertFileBytes)
	}
	if requirePrivateMode && runtime.GOOS != "windows" && linfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("private key permissions %04o are too permissive; require 0600", linfo.Mode().Perm())
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(linfo, finfo) {
		return nil, errors.New("file changed concurrently during open")
	}
	if !finfo.Mode().IsRegular() {
		return nil, errors.New("opened path is not a regular file")
	}
	if finfo.Size() > MaxCertFileBytes {
		return nil, fmt.Errorf("file exceeds max size of %d bytes", MaxCertFileBytes)
	}
	if requirePrivateMode && runtime.GOOS != "windows" && finfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("private key permissions %04o are too permissive; require 0600", finfo.Mode().Perm())
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxCertFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("file is empty")
	}
	if int64(len(data)) > MaxCertFileBytes {
		return nil, fmt.Errorf("file exceeds max size of %d bytes", MaxCertFileBytes)
	}
	return data, nil
}
