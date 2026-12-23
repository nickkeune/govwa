package ratelimit

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// pruneAt is the number of tracked keys above which expired windows are dropped.
const pruneAt = 1024

type window struct {
	start time.Time
	count int
}

// Limiter allows at most limit events per key in each fixed window.
type Limiter struct {
	mu     sync.Mutex
	limit  int
	period time.Duration
	hits   map[string]*window
}

func New(limit int, period time.Duration) *Limiter {
	return &Limiter{limit: limit, period: period, hits: make(map[string]*window)}
}

// Allow records an event for key and reports whether it is within the limit.
func (l *Limiter) Allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.hits) > pruneAt {
		for k, w := range l.hits {
			if now.Sub(w.start) >= l.period {
				delete(l.hits, k)
			}
		}
	}

	w, ok := l.hits[key]
	if !ok || now.Sub(w.start) >= l.period {
		l.hits[key] = &window{start: now, count: 1}
		return true
	}
	if w.count >= l.limit {
		return false
	}
	w.count++
	return true
}

// ClientIP returns the connection's remote IP. Forwarding headers are
// ignored because clients can set them freely.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
