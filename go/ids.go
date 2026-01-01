package main

import (
	"slices"
	"sync"
)

const rememberedIDs = 1000

// seenIDs remembers the last 1000 event ids. It is safe to use from concurrent requests.
type seenIDs struct {
	mu  sync.Mutex
	ids []string
}

// mark records id and reports whether it was new.
func (s *seenIDs) mark(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.ids, id) {
		return false
	}
	s.ids = append(s.ids, id)
	if len(s.ids) > rememberedIDs {
		s.ids = s.ids[1:]
	}
	return true
}

func (s *seenIDs) forget(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ids = slices.DeleteFunc(s.ids, func(seen string) bool { return seen == id })
}
