//go:build linux && (amd64 || arm64 || riscv64)

package oauth

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"
)

const (
	// argonCacheTTL is how long a successful secret check stays in the set.
	// A later use extends that deadline by the same amount.
	argonCacheTTL = time.Hour
	// argonCachePurge is how often expired entries are dropped. A lookup
	// also treats an expired entry as absent, so this only reclaims entries
	// that nobody asks for.
	argonCachePurge = time.Minute
	// argonCacheMaxEntries bounds memory usage across client churn.
	argonCacheMaxEntries = 10000
)

// argonSet is a decaying set of successful secret and hash digests.
// The secret itself is not retained. A removed or replaced client misses
// because the stored hash is part of the digest.
type argonSet struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	items      map[[32]byte]time.Time
	clock      time.Time
	done       chan struct{}
	stopped    chan struct{}
	stopOnce   sync.Once
}

func newArgonSet(ttl, purgeEvery time.Duration) *argonSet {
	s := &argonSet{
		ttl:        ttl,
		maxEntries: argonCacheMaxEntries,
		items:      make(map[[32]byte]time.Time),
		done:       make(chan struct{}),
	}
	if purgeEvery > 0 {
		s.stopped = make(chan struct{})
		go s.loop(purgeEvery)
	}
	return s
}

var argonCache = newArgonSet(argonCacheTTL, argonCachePurge)

// StopArgonCache stops the process-wide Argon2i purge loop and returns
// after that loop has exited. A later call does nothing.
func StopArgonCache() {
	argonCache.stop()
}

func (s *argonSet) loop(every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	defer close(s.stopped)
	for {
		select {
		case <-s.done:
			return
		case <-tick.C:
			s.purge()
		}
	}
}

// stop tells the purge loop to exit and waits until it has.
// A set that never started a loop returns immediately.
func (s *argonSet) stop() {
	s.stopOnce.Do(func() {
		close(s.done)
		if s.stopped != nil {
			<-s.stopped
		}
	})
}

func (s *argonSet) current() time.Time {
	if s.clock.IsZero() {
		return time.Now()
	}
	return s.clock
}

func (s *argonSet) setClock(t time.Time) {
	s.mu.Lock()
	s.clock = t
	s.mu.Unlock()
}

func argonCacheKey(secret, encoded string) [32]byte {
	h := sha256.New()
	h.Write([]byte("argon2i-ok\x00"))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(secret)))
	h.Write(n[:])
	h.Write([]byte(secret))
	binary.BigEndian.PutUint64(n[:], uint64(len(encoded)))
	h.Write(n[:])
	h.Write([]byte(encoded))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *argonSet) has(key [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.items[key]
	if !ok {
		return false
	}
	if !exp.After(s.current()) {
		delete(s.items, key)
		return false
	}
	return true
}

func (s *argonSet) add(key [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.current()
	if _, exists := s.items[key]; !exists && s.maxEntries > 0 && len(s.items) >= s.maxEntries {
		for k, exp := range s.items {
			if !exp.After(now) {
				delete(s.items, k)
			}
		}
		if len(s.items) >= s.maxEntries {
			var oldestKey [32]byte
			var oldestExp time.Time
			first := true
			for k, exp := range s.items {
				if first || exp.Before(oldestExp) {
					oldestKey = k
					oldestExp = exp
					first = false
				}
			}
			if !first {
				delete(s.items, oldestKey)
			}
		}
	}
	s.items[key] = now.Add(s.ttl)
}

// keepalive slides a live entry's deadline to now+extra without shrinking an
// existing later deadline or accumulating TTL past now+extra.
// An absent or already expired entry is left unchanged, as is a non-positive extra.
func (s *argonSet) keepalive(key [32]byte, extra time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.current()
	exp, ok := s.items[key]
	if !ok || extra <= 0 || !exp.After(now) {
		return
	}
	if next := now.Add(extra); next.After(exp) {
		s.items[key] = next
	}
}

func (s *argonSet) purge() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.current()
	for key, exp := range s.items {
		if !exp.After(now) {
			delete(s.items, key)
		}
	}
}

func (s *argonSet) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

func (s *argonSet) expiry(key [32]byte) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.items[key]
	return exp, ok
}
