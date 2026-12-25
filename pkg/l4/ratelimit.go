package l4

import (
	"context"
	"time"

	"golang.org/x/time/rate"
)

// rateLimiter is a reservation-based token-bucket bandwidth cap shared across
// all streams and datagram flows of one L4 tunnel in a single direction.
type rateLimiter struct {
	lim   *rate.Limiter
	burst int
}

func newRateLimiter(mbps int) *rateLimiter {
	if mbps <= 0 {
		return nil
	}
	bps := float64(mbps) * 125_000.0 // 1 Mbps = 125,000 bytes/sec
	burst := int(bps * 0.25)         // 250ms burst for smooth pacing
	if burst < 16<<10 {
		burst = 16 << 10
	}
	return &rateLimiter{
		lim:   rate.NewLimiter(rate.Limit(bps), burst),
		burst: burst,
	}
}

// Wait blocks until n bytes are permitted under the configured Mbps cap.
func (l *rateLimiter) Wait(n int64) {
	_ = l.WaitContext(context.Background(), n)
}

// WaitContext blocks until n bytes are permitted or ctx is cancelled, splitting
// requests larger than the burst size into sequential reservations.
func (l *rateLimiter) WaitContext(ctx context.Context, n int64) error {
	if l == nil || n <= 0 {
		return nil
	}
	for n > 0 {
		step := int(min(n, int64(l.burst)))
		if err := l.lim.WaitN(ctx, step); err != nil {
			return err
		}
		n -= int64(step)
	}
	return nil
}

// Allow consumes n bytes immediately if available under the configured cap
// without blocking (used for lossy UDP forwarding).
func (l *rateLimiter) Allow(n int) bool {
	if l == nil || n <= 0 {
		return true
	}
	if n > l.burst {
		return false
	}
	return l.lim.AllowN(time.Now(), n)
}
