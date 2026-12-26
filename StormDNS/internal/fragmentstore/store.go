// ==============================================================================
// StormDNS
// Author: nullroute1970
// Github: https://github.com/nullroute1970/StormDNS
// Year: 2026
// ==============================================================================

package fragmentstore

import (
	"container/list"
	"sync"
	"sync/atomic"
	"time"
)

// Store reassembles fragmented payloads with hard bounds: at most
// maxEntries in-flight assemblies (and completed markers), and at most
// maxBytes of buffered fragment payload in total. When a bound is exceeded
// the oldest assembly is evicted first, so a flood of distinct fragment keys
// cannot grow memory without limit or pin it for the whole retention window.
type Store[K comparable] struct {
	mu         sync.Mutex
	items      map[K]*entry
	itemOrder  *list.List // of K, oldest first
	completed  map[K]time.Time
	compElems  map[K]*list.Element
	compOrder  *list.List // of K, oldest first
	lastPurge  time.Time
	maxEntries int
	maxBytes   int
	totalBytes int
	// conflicts counts fragments dropped because their totalFragments did
	// not match an in-flight assembly for the same key (attack/buggy peer).
	conflicts atomic.Uint64
}

type entry struct {
	createdAt      time.Time
	totalFragments uint8
	chunks         [256][]byte
	present        [256]bool
	count          uint8
	bytes          int
	elem           *list.Element
}

func New[K comparable](capacity int) *Store[K] {
	if capacity < 1 {
		capacity = 16
	}
	// Byte budget: 64 KiB per entry slot, capped at 64 MiB total so a large
	// configured entry capacity cannot translate into gigabytes of buffering.
	maxBytes := min(capacity, 1024) * 64 * 1024
	return &Store[K]{
		items:      make(map[K]*entry, min(capacity, 1024)),
		itemOrder:  list.New(),
		completed:  make(map[K]time.Time, min(capacity, 1024)),
		compElems:  make(map[K]*list.Element, min(capacity, 1024)),
		compOrder:  list.New(),
		maxEntries: capacity,
		maxBytes:   maxBytes,
	}
}

func (s *Store[K]) Collect(key K, payload []byte, fragmentID uint8, totalFragments uint8, now time.Time, retention time.Duration) ([]byte, bool, bool) {
	if totalFragments <= 1 {
		if retention <= 0 {
			return append([]byte(nil), payload...), true, false
		}

		s.mu.Lock()
		defer s.mu.Unlock()

		s.maybePurgeLocked(now, retention)
		if expiresAt, ok := s.completed[key]; ok && now.Before(expiresAt) {
			return nil, false, true
		}

		s.deleteItemLocked(key)
		s.markCompletedLocked(key, now.Add(retention))
		return append([]byte(nil), payload...), true, false
	}

	if fragmentID >= totalFragments || len(payload) == 0 {
		// An empty fragment can never be distinguished from a missing one in
		// the chunk table and would corrupt the received count.
		return nil, false, false
	}
	if len(payload) > s.maxBytes {
		return nil, false, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.maybePurgeLocked(now, retention)

	if expiresAt, ok := s.completed[key]; ok && now.Before(expiresAt) {
		return nil, false, true
	}

	current, ok := s.items[key]
	if !ok {
		current = &entry{
			createdAt:      now,
			totalFragments: totalFragments,
		}
		current.elem = s.itemOrder.PushBack(key)
		s.items[key] = current
	} else if current.totalFragments != totalFragments {
		// Conflicting totalFragments for the same key: drop the in-flight
		// assembly and the new fragment rather than silently restarting
		// reassembly, which an attacker could exploit to keep memory occupied.
		s.deleteItemLocked(key)
		s.conflicts.Add(1)
		return nil, false, false
	}

	if current.present[fragmentID] {
		// Duplicate fragment: keep the first copy; do not touch the count
		// or byte accounting.
		return nil, false, false
	}
	current.present[fragmentID] = true
	current.chunks[fragmentID] = append([]byte(nil), payload...)
	current.count++
	current.bytes += len(payload)
	s.totalBytes += len(payload)

	if current.count >= totalFragments {
		totalSize := current.bytes
		assembled := make([]byte, 0, totalSize)
		for idx := uint8(0); idx < totalFragments; idx++ {
			assembled = append(assembled, current.chunks[idx]...)
		}
		s.deleteItemLocked(key)
		if retention > 0 {
			s.markCompletedLocked(key, now.Add(retention))
		} else {
			s.deleteCompletedLocked(key)
		}
		return assembled, true, false
	}

	s.enforceBoundsLocked(key)
	return nil, false, false
}

// ConflictCount returns the running count of fragments rejected due to a
// conflicting totalFragments value for an in-flight key.
func (s *Store[K]) ConflictCount() uint64 {
	if s == nil {
		return 0
	}
	return s.conflicts.Load()
}

func (s *Store[K]) Purge(now time.Time, retention time.Duration) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.purgeLocked(now, retention)
	s.mu.Unlock()
}

func (s *Store[K]) Remove(key K) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.deleteItemLocked(key)
	s.deleteCompletedLocked(key)
	s.mu.Unlock()
}

func (s *Store[K]) RemoveIf(match func(K) bool) {
	if s == nil || match == nil {
		return
	}

	s.mu.Lock()
	for key := range s.items {
		if match(key) {
			s.deleteItemLocked(key)
		}
	}
	for key := range s.completed {
		if match(key) {
			s.deleteCompletedLocked(key)
		}
	}
	s.mu.Unlock()
}

func (s *Store[K]) maybePurgeLocked(now time.Time, retention time.Duration) {
	if now.Sub(s.lastPurge) >= time.Second {
		s.purgeLocked(now, retention)
		s.lastPurge = now
	}
}

func (s *Store[K]) deleteItemLocked(key K) {
	current, ok := s.items[key]
	if !ok {
		return
	}
	s.totalBytes -= current.bytes
	if current.elem != nil {
		s.itemOrder.Remove(current.elem)
	}
	delete(s.items, key)
}

func (s *Store[K]) deleteCompletedLocked(key K) {
	if _, ok := s.completed[key]; !ok {
		return
	}
	delete(s.completed, key)
	if e, ok := s.compElems[key]; ok {
		s.compOrder.Remove(e)
		delete(s.compElems, key)
	}
}

func (s *Store[K]) markCompletedLocked(key K, expiresAt time.Time) {
	if _, ok := s.completed[key]; !ok {
		s.compElems[key] = s.compOrder.PushBack(key)
	}
	s.completed[key] = expiresAt
	for len(s.completed) > s.maxEntries {
		front := s.compOrder.Front()
		if front == nil {
			break
		}
		oldest := front.Value.(K)
		s.compOrder.Remove(front)
		delete(s.completed, oldest)
		delete(s.compElems, oldest)
	}
}

// enforceBoundsLocked evicts oldest assemblies (never the just-updated key
// unless it alone exceeds the byte budget) until entry/byte caps hold.
func (s *Store[K]) enforceBoundsLocked(keep K) {
	for len(s.items) > s.maxEntries || s.totalBytes > s.maxBytes {
		front := s.itemOrder.Front()
		if front == nil {
			return
		}
		oldest := front.Value.(K)
		if oldest == keep && len(s.items) == 1 {
			// Single assembly larger than the whole budget: drop it.
			s.deleteItemLocked(oldest)
			return
		}
		if oldest == keep {
			// Move on to the next-oldest.
			next := front.Next()
			if next == nil {
				return
			}
			s.deleteItemLocked(next.Value.(K))
			continue
		}
		s.deleteItemLocked(oldest)
	}
}

func (s *Store[K]) purgeLocked(now time.Time, retention time.Duration) {
	if retention <= 0 {
		for key := range s.items {
			s.deleteItemLocked(key)
		}
		for key := range s.completed {
			delete(s.completed, key)
			delete(s.compElems, key)
		}
		s.compOrder.Init()
		return
	}

	deadline := now.Add(-retention)
	for key, current := range s.items {
		if current == nil || !current.createdAt.After(deadline) {
			s.deleteItemLocked(key)
		}
	}
	for key, expiresAt := range s.completed {
		if !now.Before(expiresAt) {
			s.deleteCompletedLocked(key)
		}
	}
}
