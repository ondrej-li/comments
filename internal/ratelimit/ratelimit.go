package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter implements a bounded, thread-safe per-key token bucket rate limiter.
type Limiter struct {
	mu       sync.Mutex
	buckets  map[string]*bucket
	rate     float64 // tokens per second
	burst    float64
	maxKeys  int
	lastTrim time.Time
}

// NewLimiter creates a token-bucket limiter allowing ratePerSec tokens/sec with burst capacity.
func NewLimiter(ratePerSec float64, burst int) *Limiter {
	if ratePerSec <= 0 {
		ratePerSec = 1
	}
	if burst <= 0 {
		burst = 1
	}
	return &Limiter{
		buckets: make(map[string]*bucket),
		rate:    ratePerSec,
		burst:   float64(burst),
		maxKeys: 10000,
	}
}

// Allow consumes one token for key at time now, returning true if permitted.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastTrim) > 2*time.Minute || len(l.buckets) > l.maxKeys {
		l.trimLocked(now)
	}

	b, ok := l.buckets[key]
	if !ok {
		l.buckets[key] = &bucket{tokens: l.burst - 1, last: now}
		return true
	}

	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *Limiter) trimLocked(now time.Time) {
	l.lastTrim = now
	cutoff := now.Add(-30 * time.Minute)
	for k, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
	// Hard safety cap against memory pressure under distributed floods.
	if len(l.buckets) > l.maxKeys {
		clear(l.buckets)
	}
}

// NonceCache tracks recently seen request nonces to prevent short-window replay attacks.
type NonceCache struct {
	mu      sync.Mutex
	seen    map[string]time.Time
	ttl     time.Duration
	maxSize int
}

// NewNonceCache creates a replay cache with the given entry TTL.
func NewNonceCache(ttl time.Duration) *NonceCache {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &NonceCache{
		seen:    make(map[string]time.Time),
		ttl:     ttl,
		maxSize: 50000,
	}
}

// CheckAndMark returns true if nonce is fresh and records it; returns false if already seen.
func (c *NonceCache) CheckAndMark(nonce string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	if exp, exists := c.seen[nonce]; exists && now.Before(exp) {
		return false
	}
	if len(c.seen) >= c.maxSize {
		for k, exp := range c.seen {
			if !now.Before(exp) {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= c.maxSize {
			clear(c.seen)
		}
	}
	c.seen[nonce] = now.Add(c.ttl)
	return true
}
