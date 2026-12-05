package gateway

import (
	"math"
	"sync"
	"time"
)

const DefaultWorkspaceExecutionRPM = 120

type tokenBucket struct {
	tokens     float64
	capacity   float64
	refillRate float64 // tokens per second
	lastRefill time.Time
	lastSeen   time.Time
}

func newTokenBucket(rpm int, now time.Time) *tokenBucket {
	capTokens := float64(rpm)
	return &tokenBucket{
		tokens:     capTokens,
		capacity:   capTokens,
		refillRate: capTokens / 60.0,
		lastRefill: now,
		lastSeen:   now,
	}
}

func (b *tokenBucket) reconfigure(rpm int, now time.Time) {
	b.refill(now)
	newCap := float64(rpm)
	b.capacity = newCap
	b.refillRate = newCap / 60.0
	if b.tokens > newCap {
		b.tokens = newCap
	}
}

func (b *tokenBucket) refill(now time.Time) {
	if now.After(b.lastRefill) {
		elapsed := now.Sub(b.lastRefill).Seconds()
		b.tokens = math.Min(b.capacity, b.tokens+elapsed*b.refillRate)
		b.lastRefill = now
	}
	b.lastSeen = now
}

func (b *tokenBucket) allow(now time.Time) (bool, time.Duration) {
	b.refill(now)
	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}
	deficit := 1.0 - b.tokens
	waitSeconds := deficit / b.refillRate
	retryAfter := time.Duration(math.Ceil(waitSeconds * float64(time.Second)))
	if retryAfter < time.Millisecond {
		retryAfter = time.Millisecond
	}
	return false, retryAfter
}

// ExecutionLimiter enforces workspace-level and per-capability RPM token buckets.
type ExecutionLimiter struct {
	mu              sync.Mutex
	defaultWsRPM    int
	workspaceBucket map[string]*tokenBucket
	capBucket       map[string]*tokenBucket
	nowFn           func() time.Time
	lastSweep       time.Time
}

func NewExecutionLimiter(defaultWorkspaceRPM int) *ExecutionLimiter {
	if defaultWorkspaceRPM <= 0 {
		defaultWorkspaceRPM = DefaultWorkspaceExecutionRPM
	}
	now := time.Now()
	return &ExecutionLimiter{
		defaultWsRPM:    defaultWorkspaceRPM,
		workspaceBucket: make(map[string]*tokenBucket),
		capBucket:       make(map[string]*tokenBucket),
		nowFn:           time.Now,
		lastSweep:       now,
	}
}

// Allow checks both the workspace execution quota and (if configured) the per-capability RPM cap.
// If either bucket is exhausted, neither bucket consumes a token and the required Retry-After duration is returned.
func (l *ExecutionLimiter) Allow(workspaceID, capabilityID string, capRPM *int) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	l.sweepIdleLocked(now)

	wsB, ok := l.workspaceBucket[workspaceID]
	if !ok {
		wsB = newTokenBucket(l.defaultWsRPM, now)
		l.workspaceBucket[workspaceID] = wsB
	}
	wsB.refill(now)
	if wsB.tokens < 1.0 {
		_, wait := wsB.allow(now)
		return false, wait
	}

	if capRPM != nil && *capRPM > 0 {
		key := workspaceID + ":" + capabilityID
		cb, exists := l.capBucket[key]
		if !exists {
			cb = newTokenBucket(*capRPM, now)
			l.capBucket[key] = cb
		} else if int(cb.capacity) != *capRPM {
			cb.reconfigure(*capRPM, now)
		} else {
			cb.refill(now)
		}

		if cb.tokens < 1.0 {
			_, wait := cb.allow(now)
			return false, wait
		}
		cb.tokens -= 1.0
	}

	wsB.tokens -= 1.0
	return true, 0
}

// AllowWithLimit applies an immediate policy override to the capability bucket.
// The workspace bucket and override bucket are consumed atomically.
func (l *ExecutionLimiter) AllowWithLimit(workspaceID, capabilityID string, policyRPM, capRPM *int) (bool, time.Duration) {
	if policyRPM != nil && *policyRPM > 0 {
		return l.Allow(workspaceID, capabilityID, policyRPM)
	}
	return l.Allow(workspaceID, capabilityID, capRPM)
}

func (l *ExecutionLimiter) sweepIdleLocked(now time.Time) {
	if now.Sub(l.lastSweep) < 5*time.Minute {
		return
	}
	l.lastSweep = now
	cutoff := now.Add(-10 * time.Minute)
	for k, b := range l.workspaceBucket {
		if b.lastSeen.Before(cutoff) {
			delete(l.workspaceBucket, k)
		}
	}
	for k, b := range l.capBucket {
		if b.lastSeen.Before(cutoff) {
			delete(l.capBucket, k)
		}
	}
}
