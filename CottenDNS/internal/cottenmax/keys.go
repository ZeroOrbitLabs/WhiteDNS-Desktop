// Package cottenmax adapts a pinned Soar transport for experimental CottenDNS
// sessions. The legacy protocol never passes through this package.
package cottenmax

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const Label = "cottenmax-v1"

// SharedIdentity isolates Max's signing identity from the existing CottenDNS
// shared credential. Session encryption still uses fresh ephemeral X25519 keys.
// Holders of the shared credential share the trust boundary, as in legacy mode.
func SharedIdentity(secret string) (ed25519.PrivateKey, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("cottenmax: CottenDNS shared credential is required")
	}
	seed, err := hkdf.Key(sha256.New, []byte(secret), nil, "CottenDNS CottenMax signing identity v1", ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func Zone(domain string) string { return Label + "." + strings.ToLower(strings.Trim(domain, ". ")) }

// LoadKey never replaces an existing malformed key or silently changes identity.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, key, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, genErr
		}
		f, createErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if createErr != nil {
			return nil, createErr
		}
		_, writeErr := f.WriteString(base64.StdEncoding.EncodeToString(key.Seed()) + "\n")
		closeErr := f.Close()
		if writeErr != nil {
			return nil, writeErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid CottenMax signing key %s", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// The public signing key authenticates the server; it is not an access token.
// Shared-secret access control is a destination-bound MAC inside the
// encrypted stream-open descriptor. The descriptor is bound to one client
// instance (session ID), carries a random nonce and expires after
// admissionTTL, so a leaked descriptor cannot be reused indefinitely or
// replayed more than admissionMaxUses times (domain failover may present
// the same descriptor to a few zones of the same server).
const (
	admissionTTL     = 5 * time.Minute
	admissionMaxUses = 4
	admissionMaxSeen = 65536
)

func targetTag(secret, bound string) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte("CottenMax stream admission v2\x00"))
	h.Write([]byte(bound))
	return h.Sum(nil)[:16]
}

func signTarget(secret, sessionID, target string) string {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		// rand failure is catastrophic; a zero nonce still expires, and the
		// server use-count cache bounds replay.
		clear(nonce)
	}
	bound := strconv.FormatInt(time.Now().Add(admissionTTL).Unix(), 10) + "~" +
		base64.RawURLEncoding.EncodeToString(nonce) + "~" + sessionID + "~" + target
	return base64.RawURLEncoding.EncodeToString(targetTag(secret, bound)) + "@" + bound
}

// verifyTarget returns the target plus the nonce/expiry for replay accounting.
func verifyTarget(secret, signed string) (string, string, time.Time, error) {
	tagText, bound, ok := strings.Cut(signed, "@")
	tag, err := base64.RawURLEncoding.DecodeString(tagText)
	if !ok || err != nil || !hmac.Equal(tag, targetTag(secret, bound)) {
		return "", "", time.Time{}, errors.New("cottenmax: stream admission failed")
	}
	parts := strings.SplitN(bound, "~", 4)
	if len(parts) != 4 || parts[2] == "" || parts[3] == "" {
		return "", "", time.Time{}, errors.New("cottenmax: stream admission failed")
	}
	expiryUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return "", "", time.Time{}, errors.New("cottenmax: stream admission failed")
	}
	expiry := time.Unix(expiryUnix, 0)
	now := time.Now()
	if now.After(expiry) || expiry.After(now.Add(2*admissionTTL)) {
		return "", "", time.Time{}, errors.New("cottenmax: stream admission expired")
	}
	return parts[3], parts[1], expiry, nil
}

// admissionCache bounds descriptor replay: each nonce may be presented at
// most admissionMaxUses times before its expiry.
type admissionCache struct {
	mu   sync.Mutex
	seen map[string]admissionUse
}

type admissionUse struct {
	uses   int
	expiry time.Time
}

func (c *admissionCache) allow(nonce string, expiry time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = make(map[string]admissionUse)
	}
	now := time.Now()
	if len(c.seen) >= admissionMaxSeen {
		for k, v := range c.seen {
			if now.After(v.expiry) {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= admissionMaxSeen {
			return false
		}
	}
	use := c.seen[nonce]
	if use.uses >= admissionMaxUses {
		return false
	}
	use.uses++
	use.expiry = expiry
	c.seen[nonce] = use
	return true
}
