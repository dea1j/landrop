package security

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	defaultRatePerSec      = 25.0
	defaultBurst           = 60
	defaultMaxEntries      = 4096
	defaultIdleTTL         = 10 * time.Minute
	defaultPINMaxFailures  = 5
	defaultPINLockDuration = 60 * time.Second
)

// NormalizeClientIP extracts and normalizes an IP address from a host:port or bare IP string.
func NormalizeClientIP(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return "unknown"
	}

	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")

	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

// RateLimiterConfig configures the per-IP token-bucket rate limiter.
type RateLimiterConfig struct {
	Rate       float64
	Burst      int
	MaxEntries int
	IdleTTL    time.Duration
	Now        func() time.Time
}

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

// RateLimiter enforces bounded-memory per-IP token-bucket rate limits.
type RateLimiter struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	maxEntries int
	idleTTL    time.Duration
	now        func() time.Time
	buckets    map[string]*bucket
}

// NewRateLimiter constructs a RateLimiter with safe production defaults for zero-valued fields.
func NewRateLimiter(cfg RateLimiterConfig) *RateLimiter {
	if cfg.Rate <= 0 {
		cfg.Rate = defaultRatePerSec
	}
	if cfg.Burst <= 0 {
		cfg.Burst = defaultBurst
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = defaultMaxEntries
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = defaultIdleTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	return &RateLimiter{
		rate:       cfg.Rate,
		burst:      float64(cfg.Burst),
		maxEntries: cfg.MaxEntries,
		idleTTL:    cfg.IdleTTL,
		now:        cfg.Now,
		buckets:    make(map[string]*bucket),
	}
}

// Allow consumes one token for key (normalized IP) and reports whether the request is permitted.
func (rl *RateLimiter) Allow(key string) bool {
	ip := NormalizeClientIP(key)
	now := rl.now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, exists := rl.buckets[ip]
	if !exists {
		if len(rl.buckets) >= rl.maxEntries {
			rl.evictLocked(now)
		}
		b = &bucket{
			tokens:   rl.burst,
			lastSeen: now,
		}
		rl.buckets[ip] = b
	} else {
		elapsed := now.Sub(b.lastSeen).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * rl.rate
			if b.tokens > rl.burst {
				b.tokens = rl.burst
			}
		}
		b.lastSeen = now
	}

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (rl *RateLimiter) evictLocked(now time.Time) {
	cutoff := now.Add(-rl.idleTTL)
	for k, b := range rl.buckets {
		if b.lastSeen.Before(cutoff) {
			delete(rl.buckets, k)
		}
	}
	if len(rl.buckets) < rl.maxEntries {
		return
	}

	// Still full: evict the single stalest entry.
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range rl.buckets {
		if first || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
			first = false
		}
	}
	if !first {
		delete(rl.buckets, oldestKey)
	}
}

// PINLimiterConfig configures brute-force protection for PIN verification.
type PINLimiterConfig struct {
	MaxFailures     int
	LockoutDuration time.Duration
	MaxEntries      int
	Now             func() time.Time
}

type pinRecord struct {
	failures    int
	lockedUntil time.Time
	lastSeen    time.Time
}

// PINLimiter tracks consecutive failed PIN attempts per IP and enforces temporary lockouts.
type PINLimiter struct {
	mu              sync.Mutex
	maxFailures     int
	lockoutDuration time.Duration
	maxEntries      int
	now             func() time.Time
	records         map[string]*pinRecord
}

// NewPINLimiter creates a PINLimiter with safe defaults (5 failures -> 60s lockout).
func NewPINLimiter(cfg PINLimiterConfig) *PINLimiter {
	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = defaultPINMaxFailures
	}
	if cfg.LockoutDuration <= 0 {
		cfg.LockoutDuration = defaultPINLockDuration
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = defaultMaxEntries
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	return &PINLimiter{
		maxFailures:     cfg.MaxFailures,
		lockoutDuration: cfg.LockoutDuration,
		maxEntries:      cfg.MaxEntries,
		now:             cfg.Now,
		records:         make(map[string]*pinRecord),
	}
}

// PINAttemptResult describes the atomic outcome of PINLimiter.Attempt.
type PINAttemptResult struct {
	// Allowed is false when the client IP was already locked out prior to this attempt.
	Allowed bool
	// Verified is true when Allowed is true and verify returned true.
	Verified bool
	// Locked is true when the client IP is locked out (either already or due to this failed attempt).
	Locked bool
	// RetryAfter is the remaining lockout duration when Locked is true.
	RetryAfter time.Duration
}

// Attempt atomically checks lockout status for key, invokes verify while holding the
// limiter lock so concurrent requests cannot race past MaxFailures, and updates
// failure/lockout state in one critical section.
// Callers must pass a fast, non-blocking verify callback (such as Authenticator.VerifyPIN).
func (pl *PINLimiter) Attempt(key string, verify func() bool) PINAttemptResult {
	ip := NormalizeClientIP(key)
	now := pl.now()

	pl.mu.Lock()
	defer pl.mu.Unlock()

	rec, exists := pl.records[ip]
	if exists {
		if now.Before(rec.lockedUntil) {
			rec.lastSeen = now
			return PINAttemptResult{
				Allowed:    false,
				Verified:   false,
				Locked:     true,
				RetryAfter: rec.lockedUntil.Sub(now),
			}
		}
		if !rec.lockedUntil.IsZero() {
			rec.failures = 0
			rec.lockedUntil = time.Time{}
		}
	}

	if verify != nil && verify() {
		delete(pl.records, ip)
		return PINAttemptResult{
			Allowed:  true,
			Verified: true,
		}
	}

	if !exists {
		if len(pl.records) >= pl.maxEntries {
			pl.evictLocked(now)
		}
		rec = &pinRecord{}
		pl.records[ip] = rec
	}

	rec.failures++
	rec.lastSeen = now
	if rec.failures >= pl.maxFailures {
		rec.lockedUntil = now.Add(pl.lockoutDuration)
		return PINAttemptResult{
			Allowed:    true,
			Verified:   false,
			Locked:     true,
			RetryAfter: pl.lockoutDuration,
		}
	}

	return PINAttemptResult{
		Allowed:  true,
		Verified: false,
	}
}

// Check reports whether the client IP is allowed to attempt PIN verification.
// When blocked, retryAfter indicates how long until the lockout expires.
func (pl *PINLimiter) Check(key string) (allowed bool, retryAfter time.Duration) {
	ip := NormalizeClientIP(key)
	now := pl.now()

	pl.mu.Lock()
	defer pl.mu.Unlock()

	rec, exists := pl.records[ip]
	if !exists {
		return true, 0
	}
	if now.Before(rec.lockedUntil) {
		return false, rec.lockedUntil.Sub(now)
	}
	if !rec.lockedUntil.IsZero() {
		// Lockout expired cleanly; reset counter so user gets fresh attempts.
		rec.failures = 0
		rec.lockedUntil = time.Time{}
	}
	return true, 0
}

// RecordFailure logs a failed PIN attempt for key and returns whether the IP is now locked out.
func (pl *PINLimiter) RecordFailure(key string) (locked bool, retryAfter time.Duration) {
	ip := NormalizeClientIP(key)
	now := pl.now()

	pl.mu.Lock()
	defer pl.mu.Unlock()

	rec, exists := pl.records[ip]
	if !exists {
		if len(pl.records) >= pl.maxEntries {
			pl.evictLocked(now)
		}
		rec = &pinRecord{}
		pl.records[ip] = rec
	}

	if now.Before(rec.lockedUntil) {
		rec.lastSeen = now
		return true, rec.lockedUntil.Sub(now)
	}
	if !rec.lockedUntil.IsZero() {
		rec.failures = 0
		rec.lockedUntil = time.Time{}
	}

	rec.failures++
	rec.lastSeen = now
	if rec.failures >= pl.maxFailures {
		rec.lockedUntil = now.Add(pl.lockoutDuration)
		return true, pl.lockoutDuration
	}
	return false, 0
}

// RecordSuccess clears any accumulated PIN failure state for key.
func (pl *PINLimiter) RecordSuccess(key string) {
	ip := NormalizeClientIP(key)

	pl.mu.Lock()
	defer pl.mu.Unlock()
	delete(pl.records, ip)
}

func (pl *PINLimiter) evictLocked(now time.Time) {
	cutoff := now.Add(-pl.lockoutDuration * 2)
	for k, r := range pl.records {
		if !now.Before(r.lockedUntil) && r.lastSeen.Before(cutoff) {
			delete(pl.records, k)
		}
	}
	if len(pl.records) < pl.maxEntries {
		return
	}

	// Prefer evicting an unlocked oldest entry; fall back to absolute oldest if all locked.
	var oldestKey string
	var oldestTime time.Time
	found := false
	for k, r := range pl.records {
		if now.Before(r.lockedUntil) {
			continue
		}
		if !found || r.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = r.lastSeen
			found = true
		}
	}
	if !found {
		for k, r := range pl.records {
			if !found || r.lastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = r.lastSeen
				found = true
			}
		}
	}
	if found {
		delete(pl.records, oldestKey)
	}
}
