package authapi

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// sameOriginGuard [Private]: blocks form posts from another origin.
func (m *Module) sameOriginGuard() gin.HandlerFunc {
	baseScheme, baseHost := "http", ""
	if m.PublicBaseURL != "" {
		if parsed, err := url.Parse(m.PublicBaseURL); err == nil {
			baseScheme, baseHost = parsed.Scheme, parsed.Host
		}
	}
	return func(c *gin.Context) {
		if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead {
			c.Next()
			return
		}
		source := c.GetHeader("Origin")
		if source == "" {
			source = c.GetHeader("Referer")
		}
		// A page with "Referrer-Policy: no-referrer" sends "null"; the browser says itself that it is the same site.
		if source == "" || source == "null" && c.GetHeader("Sec-Fetch-Site") == "same-origin" {
			c.Next()
			return
		}
		parsed, err := url.Parse(source)
		if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			message(c, http.StatusForbidden, "Cross-site request blocked.")
			c.Abort()
			return
		}
		expectedScheme, expectedHost := baseScheme, baseHost
		if expectedHost == "" {
			expectedHost = c.Request.Host
			if c.Request.TLS != nil {
				expectedScheme = "https"
			}
		}
		if !strings.EqualFold(parsed.Scheme, expectedScheme) || !strings.EqualFold(parsed.Host, expectedHost) {
			message(c, http.StatusForbidden, "Cross-site request blocked.")
			c.Abort()
			return
		}
		c.Next()
	}
}

// keyLimiter [Private]: counts attempts per key in memory.
type keyLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time

	longest time.Duration // longest window seen
	swept   time.Time
}

// newKeyLimiter [Private]: creates an empty limiter.
func newKeyLimiter() *keyLimiter {
	return &keyLimiter{hits: make(map[string][]time.Time)}
}

// allow [Private]: records an attempt and reports whether it is under the limit.
func (l *keyLimiter) allow(key string, limit int, window time.Duration) bool {
	if l == nil || limit < 0 {
		return true
	}
	if limit == 0 {
		limit = 10
	}
	now := time.Now()
	cutoff := now.Add(-window)
	l.mu.Lock()
	defer l.mu.Unlock()
	recent := l.hits[key][:0]
	for _, hit := range l.hits[key] {
		if hit.After(cutoff) {
			recent = append(recent, hit)
		}
	}
	if len(recent) >= limit {
		l.hits[key] = recent
		return false
	}
	l.hits[key] = append(recent, now)
	l.longest = max(l.longest, window)
	if len(l.hits) > 10000 && now.Sub(l.swept) > time.Minute {
		l.swept = now
		for candidate, hits := range l.hits {
			if len(hits) == 0 || hits[len(hits)-1].Before(now.Add(-l.longest)) {
				delete(l.hits, candidate)
			}
		}
	}
	return true
}

// reset [Private]: clears the attempts of a key.
func (l *keyLimiter) reset(key string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.hits, key)
	l.mu.Unlock()
}
