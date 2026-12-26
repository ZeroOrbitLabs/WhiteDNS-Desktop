// ==============================================================================
// CottenDNS
// Author: tajirax
// Github: https://github.com/TaJirax/CottenDns
// Year: 2026
// ==============================================================================
// server_tls.go — TLS material shared by the DoT and DoH listeners. Resolution
// order matches the operator's intent (and is only run when DoT/DoH is enabled):
//
//  1. TLS_CERT_FILE + TLS_KEY_FILE      — a real cert; the best DPI disguise.
//  2. ACME / Let's Encrypt for DOMAIN   — auto-obtained + renewed, needs :443.
//  3. persistent self-signed on disk   — generated once, reused (0600).
//
// This TLS layer makes traffic look like ordinary encrypted DNS. Payload
// protection depends on the configured tunnel method: AEAD methods (3/4/5)
// and negotiated encrypted downstream authenticate frames, but legacy
// methods (0/1/2, auto-detect) do not give the same guarantee, so the
// self-signed fallback is only a last resort — clients should pin the
// persistent fingerprint below rather than skip verification.
// ==============================================================================

package udpserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

// buildStreamTLSConfig assembles the *tls.Config used by both encrypted-DNS
// listeners. h2 stays first in NextProtos so the DoH HTTP/2 server negotiates
// correctly; the DoT listener ignores ALPN. Returns an error only when provided
// cert files fail to load — the ACME and self-signed paths cannot fail closed
// here, so an enabled listener always comes up.
func (s *Server) buildStreamTLSConfig() (*tls.Config, error) {
	// 1. Operator-provided real certificate.
	if s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load TLS cert/key: %w", err)
		}
		s.log.Infof("\U0001F510 <green>Encrypted-DNS TLS: using provided certificate</green>")
		return &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}, nil
	}

	// Generate the fallback before configuring ACME. autocert obtains a
	// certificate lazily during the first handshake, so a simple control-flow
	// "fallback" after TLSConfig() can never run when issuance fails.
	fallback, err := loadOrCreateSelfSignedCert(s.cfg.ConfigDir, s.cfg.Domain)
	if err != nil {
		return nil, fmt.Errorf("self-signed cert: %w", err)
	}

	// 2. ACME / Let's Encrypt for the tunnel domain(s). The TLS-ALPN-01 challenge
	//    is answered on the same 443 TLS handshake the DoH listener already serves,
	//    so no extra port is needed. Falls through to self-signed when no domain
	//    is eligible (e.g. an IP-only deployment).
	acmeReachable := s.cfg.DoHListenerEnabled && s.cfg.DoHTLSEnabled && s.cfg.DoHListenPort == 443
	if s.cfg.ACMEEnabled && acmeReachable {
		if hosts := acmeEligibleDomains(s.cfg.Domain); len(hosts) > 0 {
			m := &autocert.Manager{
				Prompt:     autocert.AcceptTOS,
				Cache:      autocert.DirCache(s.cfg.ACMECacheDir),
				HostPolicy: autocert.HostWhitelist(hosts...),
				Email:      s.cfg.ACMEEmail,
			}
			cfg := m.TLSConfig() // installs GetCertificate + the acme-tls/1 ALPN
			cfg.MinVersion = tls.VersionTLS12
			managerGetCertificate := cfg.GetCertificate
			cfg.Certificates = []tls.Certificate{fallback}
			cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				cert, getErr := managerGetCertificate(hello)
				if getErr == nil && cert != nil {
					return cert, nil
				}
				// Keep encrypted DNS usable when issuance/renewal is temporarily
				// unavailable. Operators can observe the event and clients may pin
				// the stable configured certificate for production deployments.
				s.tlsHandshakeFailures.Add(1)
				now := time.Now().Unix()
				if last := s.tlsFallbackLogUnix.Load(); now-last >= 60 &&
					s.tlsFallbackLogUnix.CompareAndSwap(last, now) {
					s.log.Warnf("\U0001F513 <yellow>Encrypted-DNS TLS: ACME certificate unavailable (%v); falling back to persistent self-signed certificate — clients pinning the ACME cert will reject this</yellow>", getErr)
				}
				return &fallback, nil
			}
			s.log.Infof("\U0001F510 <green>Encrypted-DNS TLS: ACME/Let's Encrypt for <cyan>%s</cyan></green>", strings.Join(hosts, ", "))
			return cfg, nil
		}
	}

	// 3. Self-signed fallback so the listener always starts.
	s.log.Warnf("\U0001F513 <yellow>Encrypted-DNS TLS: persistent self-signed certificate (clients must pin the fingerprint or skip verification)</yellow>")
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{fallback},
	}, nil
}

func dotTLSConfig(base *tls.Config) *tls.Config {
	if base == nil {
		return nil
	}
	cfg := base.Clone()
	cfg.NextProtos = mergeALPN([]string{"dot"}, base.NextProtos)
	return cfg
}

func dohTLSConfig(base *tls.Config) *tls.Config {
	if base == nil {
		return nil
	}
	cfg := base.Clone()
	cfg.NextProtos = mergeALPN([]string{"h2", "http/1.1"}, base.NextProtos)
	return cfg
}

func mergeALPN(first, existing []string) []string {
	result := make([]string, 0, len(first)+len(existing))
	seen := make(map[string]struct{}, len(first)+len(existing))
	for _, group := range [][]string{first, existing} {
		for _, proto := range group {
			if proto == "" {
				continue
			}
			if _, ok := seen[proto]; ok {
				continue
			}
			seen[proto] = struct{}{}
			result = append(result, proto)
		}
	}
	return result
}

// acmeEligibleDomains keeps only entries Let's Encrypt can actually issue for:
// real DNS names, no IPs and no wildcards (which need DNS-01, not TLS-ALPN-01).
func acmeEligibleDomains(domains []string) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		d = strings.TrimSpace(strings.TrimSuffix(d, "."))
		if d == "" || strings.Contains(d, "*") || strings.Contains(d, "/") {
			continue
		}
		if net.ParseIP(d) != nil {
			continue // an IP literal is not ACME-issuable
		}
		if !strings.Contains(d, ".") {
			continue // needs at least one dot to be a public name
		}
		out = append(out, d)
	}
	return out
}

// loadOrCreateSelfSignedCert persists the fallback identity so its
// fingerprint is stable across restarts and pinnable. Files are 0600.
// Existing malformed/partial material is an explicit error, never silently
// overwritten (that would silently change the pinned identity).
// selfSignedCertMu serializes identity load/generate in-process so the
// key-only orphan check cannot race a concurrent writer in this process.
// (Two server processes sharing one ConfigDir remains an operator error;
// the O_EXCL writes still prevent silent identity overwrite there.)
var selfSignedCertMu sync.Mutex

func loadOrCreateSelfSignedCert(dir string, domains []string) (tls.Certificate, error) {
	selfSignedCertMu.Lock()
	defer selfSignedCertMu.Unlock()
	if dir == "" {
		dir = "."
	}
	certPath := filepath.Join(dir, "cottendns-selfsigned-cert.pem")
	keyPath := filepath.Join(dir, "cottendns-selfsigned-key.pem")
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("load persistent self-signed cert %s: %w", certPath, err)
		}
		if len(cert.Certificate) > 0 {
			leaf, err := x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				return tls.Certificate{}, fmt.Errorf("parse persistent self-signed cert %s: %w", certPath, err)
			}
			cert.Leaf = leaf
			if time.Now().After(leaf.NotAfter) {
				return tls.Certificate{}, fmt.Errorf("persistent self-signed cert %s expired %s; remove it to regenerate", certPath, leaf.NotAfter.Format(time.RFC3339))
			}
		}
		if err := os.Chmod(certPath, 0o600); err != nil {
			return tls.Certificate{}, fmt.Errorf("chmod persistent self-signed cert: %w", err)
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			return tls.Certificate{}, fmt.Errorf("chmod persistent self-signed key: %w", err)
		}
		return cert, nil
	case errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist):
		// generate below
	case errors.Is(certErr, os.ErrNotExist) && keyErr == nil:
		// Crash between key and cert write: this identity was never served,
		// so removing the orphan key and regenerating cannot break pinning.
		if err := os.Remove(keyPath); err != nil {
			return tls.Certificate{}, fmt.Errorf("remove orphan self-signed key: %w", err)
		}
	case errors.Is(certErr, os.ErrNotExist) || errors.Is(keyErr, os.ErrNotExist):
		return tls.Certificate{}, fmt.Errorf("persistent self-signed material incomplete: cert=%v key=%v", certErr, keyErr)
	default:
		return tls.Certificate{}, fmt.Errorf("read persistent self-signed material: cert=%v key=%v", certErr, keyErr)
	}
	cert, err := generateSelfSignedCert(domains)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, err
	}
	writeExclusive := func(path string, pemBytes []byte) error {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(pemBytes); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}
	keyPEMOut := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certPEMOut := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	if err := writeExclusive(keyPath, keyPEMOut); err != nil {
		return tls.Certificate{}, fmt.Errorf("write persistent self-signed key: %w", err)
	}
	if err := writeExclusive(certPath, certPEMOut); err != nil {
		return tls.Certificate{}, fmt.Errorf("write persistent self-signed cert: %w", err)
	}
	return cert, nil
}

// generateSelfSignedCert mints an in-memory ECDSA P-256 certificate covering the
// tunnel domains (DNS SANs) plus any IP literals among them (IP SANs), so a
// client connecting by domain or by raw IP can still validate/pin it.
func generateSelfSignedCert(domains []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: firstNonEmpty(domains, "cottendns.local")},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, d := range domains {
		d = strings.TrimSpace(strings.TrimSuffix(d, "."))
		if d == "" {
			continue
		}
		if ip := net.ParseIP(d); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, d)
		}
	}
	if len(tmpl.DNSNames) == 0 && len(tmpl.IPAddresses) == 0 {
		tmpl.DNSNames = []string{"cottendns.local"}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: tmpl}, nil
}

func firstNonEmpty(values []string, fallback string) string {
	for _, v := range values {
		if s := strings.TrimSpace(strings.TrimSuffix(v, ".")); s != "" {
			return s
		}
	}
	return fallback
}
