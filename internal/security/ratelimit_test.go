package security

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeClientIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want string
	}{
		{in: "192.168.1.42:54321", want: "192.168.1.42"},
		{in: "[::ffff:192.168.1.42]:54321", want: "192.168.1.42"},
		{in: "[::1]:8080", want: "::1"},
		{in: "10.0.0.5", want: "10.0.0.5"},
		{in: "   ", want: "unknown"},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			if got := NormalizeClientIP(tc.in); got != tc.want {
				t.Fatalf("NormalizeClientIP(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRateLimiterBurstRefillAndEviction(t *testing.T) {
	t.Parallel()

	current := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(RateLimiterConfig{
		Rate:       2, // 2 tokens/sec
		Burst:      3,
		MaxEntries: 2,
		IdleTTL:    10 * time.Second,
		Now:        func() time.Time { return current },
	})

	// Exhaust burst of 3 for client A.
	for i := range 3 {
		if !rl.Allow("192.168.1.10:1111") {
			t.Fatalf("request %d within burst rejected", i+1)
		}
	}
	if rl.Allow("192.168.1.10:2222") {
		t.Fatal("4th immediate request from same IP should be rate limited")
	}

	// Advance 500ms -> refills 1 token.
	current = current.Add(500 * time.Millisecond)
	if !rl.Allow("192.168.1.10:3333") {
		t.Fatal("expected 1 refilled token after 500ms")
	}
	if rl.Allow("192.168.1.10:3333") {
		t.Fatal("expected immediate follow-up to be denied")
	}

	// Fill MaxEntries=2 and verify bounded eviction on 3rd distinct IP.
	if !rl.Allow("192.168.1.11:1000") {
		t.Fatal("expected client B to be allowed")
	}
	current = current.Add(15 * time.Second)
	if !rl.Allow("192.168.1.12:1000") {
		t.Fatal("expected client C to be allowed after eviction")
	}
	if len(rl.buckets) > 2 {
		t.Fatalf("buckets size = %d, exceeds MaxEntries 2", len(rl.buckets))
	}
}

func TestPINLimiterLockoutExpiryAndReset(t *testing.T) {
	t.Parallel()

	current := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	pl := NewPINLimiter(PINLimiterConfig{
		MaxFailures:     5,
		LockoutDuration: 60 * time.Second,
		MaxEntries:      3,
		Now:             func() time.Time { return current },
	})

	ip := "192.168.1.50:4444"
	for i := range 4 {
		locked, retry := pl.RecordFailure(ip)
		if locked || retry != 0 {
			t.Fatalf("failure %d unexpectedly locked: (%v, %v)", i+1, locked, retry)
		}
		allowed, _ := pl.Check(ip)
		if !allowed {
			t.Fatalf("client blocked early after %d failures", i+1)
		}
	}

	// 5th failure triggers lockout.
	locked, retry := pl.RecordFailure(ip)
	if !locked || retry != 60*time.Second {
		t.Fatalf("5th failure = (%v, %v), want (true, 60s)", locked, retry)
	}

	// Check midway through lockout.
	current = current.Add(25 * time.Second)
	allowed, remaining := pl.Check(ip)
	if allowed || remaining != 35*time.Second {
		t.Fatalf("Check midway = (%v, %v), want (false, 35s)", allowed, remaining)
	}

	// Another IP is unaffected.
	if otherAllowed, _ := pl.Check("192.168.1.51:5555"); !otherAllowed {
		t.Fatal("unrelated IP should not be locked out")
	}

	// Advance past lockout expiration -> allowed again with clean counter.
	current = current.Add(36 * time.Second)
	allowed, remaining = pl.Check(ip)
	if !allowed || remaining != 0 {
		t.Fatalf("Check after expiry = (%v, %v), want (true, 0)", allowed, remaining)
	}

	// Verify RecordSuccess clears accumulated failures.
	_, _ = pl.RecordFailure(ip)
	_, _ = pl.RecordFailure(ip)
	pl.RecordSuccess(ip)
	for i := range 4 {
		if l, _ := pl.RecordFailure(ip); l {
			t.Fatalf("locked early on attempt %d after RecordSuccess reset", i+1)
		}
	}
}

func TestLimitersConcurrentRace(t *testing.T) {
	t.Parallel()

	rl := NewRateLimiter(RateLimiterConfig{Rate: 1000, Burst: 100, MaxEntries: 32})
	pl := NewPINLimiter(PINLimiterConfig{MaxFailures: 5, LockoutDuration: time.Second, MaxEntries: 32})

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				ip := fmt.Sprintf("192.168.1.%d:%d", (id+i)%40, 10000+i)
				_ = rl.Allow(ip)
				_, _ = pl.Check(ip)
				if i%3 == 0 {
					_, _ = pl.RecordFailure(ip)
				} else {
					pl.RecordSuccess(ip)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestPINLimiterAttemptAtomicAndConcurrent(t *testing.T) {
	t.Parallel()

	t.Run("parallel attempts cannot bypass MaxFailures", func(t *testing.T) {
		t.Parallel()

		const (
			maxFailures = 5
			goroutines  = 50
		)
		pl := NewPINLimiter(PINLimiterConfig{
			MaxFailures:     maxFailures,
			LockoutDuration: 60 * time.Second,
		})

		ip := "192.168.1.77:55555"
		start := make(chan struct{})
		var (
			verifyCalls atomic.Int64
			allowedCnt  atomic.Int64
			blockedCnt  atomic.Int64
			lockedCnt   atomic.Int64
			wg          sync.WaitGroup
		)

		for range goroutines {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res := pl.Attempt(ip, func() bool {
					verifyCalls.Add(1)
					return false
				})
				if res.Verified {
					t.Errorf("unexpected Verified=true on failing attempt")
				}
				if res.Allowed {
					allowedCnt.Add(1)
				} else {
					blockedCnt.Add(1)
					if !res.Locked || res.RetryAfter <= 0 {
						t.Errorf("blocked attempt missing lockout metadata: %+v", res)
					}
				}
				if res.Locked {
					lockedCnt.Add(1)
				}
			}()
		}

		close(start)
		wg.Wait()

		if got := verifyCalls.Load(); got != maxFailures {
			t.Fatalf("verify invoked %d times across %d concurrent goroutines, want strictly %d", got, goroutines, maxFailures)
		}
		if got := allowedCnt.Load(); got != maxFailures {
			t.Fatalf("allowed attempts = %d, want %d", got, maxFailures)
		}
		if got := blockedCnt.Load(); got != goroutines-maxFailures {
			t.Fatalf("blocked attempts = %d, want %d", got, goroutines-maxFailures)
		}
		// The 5th allowed failure + all 45 blocked attempts report Locked=true.
		if got := lockedCnt.Load(); got != goroutines-maxFailures+1 {
			t.Fatalf("locked results = %d, want %d", got, goroutines-maxFailures+1)
		}
	})

	t.Run("success resets failures and expiry lifts lockout via Attempt", func(t *testing.T) {
		t.Parallel()

		current := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)
		pl := NewPINLimiter(PINLimiterConfig{
			MaxFailures:     3,
			LockoutDuration: 30 * time.Second,
			Now:             func() time.Time { return current },
		})

		ip := "192.168.1.88:1234"
		// 2 failures then 1 success clears failure count.
		for range 2 {
			res := pl.Attempt(ip, func() bool { return false })
			if !res.Allowed || res.Verified || res.Locked {
				t.Fatalf("unexpected intermediate failure result: %+v", res)
			}
		}
		okRes := pl.Attempt(ip, func() bool { return true })
		if !okRes.Allowed || !okRes.Verified || okRes.Locked {
			t.Fatalf("unexpected success result: %+v", okRes)
		}

		// Trigger full lockout with 3 new failures.
		for i := range 3 {
			res := pl.Attempt(ip, func() bool { return false })
			wantLocked := i == 2
			if res.Locked != wantLocked {
				t.Fatalf("attempt %d Locked = %v, want %v", i+1, res.Locked, wantLocked)
			}
		}

		// While locked out, verify must NOT be invoked even if PIN would be right.
		called := false
		blocked := pl.Attempt(ip, func() bool {
			called = true
			return true
		})
		if called || blocked.Allowed || blocked.Verified || !blocked.Locked || blocked.RetryAfter != 30*time.Second {
			t.Fatalf("locked Attempt = (called=%v, res=%+v), want blocked without calling verify", called, blocked)
		}

		// Advance past lockout -> valid PIN succeeds.
		current = current.Add(31 * time.Second)
		recovered := pl.Attempt(ip, func() bool { return true })
		if !recovered.Allowed || !recovered.Verified || recovered.Locked {
			t.Fatalf("post-expiry Attempt = %+v, want Allowed+Verified", recovered)
		}
	})
}
