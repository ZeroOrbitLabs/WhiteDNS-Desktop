package udpserver

import (
	"sync"
	"time"
)

// preSessionRateLimiter is a token bucket limiting pre-session packets
// (SESSION_INIT and MTU probes) per source IP plus a global bucket. Source
// addresses are resolver IPs and may be shared by many clients, so limits
// are generous; the goal is bounding session-slot exhaustion and probe
// amplification floods, not shaping legitimate setup traffic.
type preSessionRateLimiter struct {
	mu        sync.Mutex
	perIP     map[string]*tokenBucket
	global    tokenBucket
	lastPrune time.Time
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

const (
	preSessionPerIPRate   = 50.0 // tokens per second per source IP
	preSessionPerIPBurst  = 200.0
	preSessionGlobalRate  = 2000.0
	preSessionGlobalBurst = 5000.0
	preSessionMaxIPStates = 16384
)

func newPreSessionRateLimiter() *preSessionRateLimiter {
	return &preSessionRateLimiter{
		perIP:  make(map[string]*tokenBucket),
		global: tokenBucket{tokens: preSessionGlobalBurst, last: time.Now()},
	}
}

func (b *tokenBucket) allow(now time.Time, rate, burst float64) bool {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// allow reports whether a pre-session packet from sourceIP may proceed.
// An empty sourceIP (internal/test paths) is only subject to the global cap.
func (l *preSessionRateLimiter) allow(sourceIP string, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.global.allow(now, preSessionGlobalRate, preSessionGlobalBurst) {
		return false
	}
	if sourceIP == "" {
		return true
	}
	bucket, ok := l.perIP[sourceIP]
	if !ok {
		if len(l.perIP) >= preSessionMaxIPStates {
			// Map full of (possibly spoofed) sources: don't grow further;
			// the global bucket above still bounds total rate.
			l.pruneLocked(now)
			if len(l.perIP) >= preSessionMaxIPStates {
				return true
			}
		}
		bucket = &tokenBucket{tokens: preSessionPerIPBurst, last: now}
		l.perIP[sourceIP] = bucket
	}
	return bucket.allow(now, preSessionPerIPRate, preSessionPerIPBurst)
}

func (l *preSessionRateLimiter) pruneLocked(now time.Time) {
	if now.Sub(l.lastPrune) < time.Minute {
		return
	}
	l.lastPrune = now
	for ip, bucket := range l.perIP {
		if now.Sub(bucket.last) > 5*time.Minute {
			delete(l.perIP, ip)
		}
	}
}
