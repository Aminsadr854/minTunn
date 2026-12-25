package main

import (
	"sync"
)

// gameDupMaxPayload is the maximum ciphertext length duplicated by game-dup
// (~300B inner game packet + AEAD tag). Larger bulk packets are sent once so
// bandwidth isn't wasted on downloads/updates running alongside the game.
const gameDupMaxPayload = 340

// dupFilter is a 64-packet sliding-window deduplicator for game-dup.
// Callers must check Seen before AEAD authentication and call Commit only
// after authentication succeeds so spoofed packets cannot poison state.
type dupFilter struct {
	mu     sync.Mutex
	inited bool
	maxSeq uint32
	bitmap uint64
}

// Seen reports whether seq has already been committed or lies behind the
// 64-packet sliding window. It never mutates filter state.
func (f *dupFilter) Seen(seq uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.inited {
		return false
	}
	diff := int32(seq - f.maxSeq)
	switch {
	case diff > 0:
		return false
	case diff == 0:
		return true
	default:
		ago := f.maxSeq - seq
		if ago >= 64 {
			return true
		}
		return f.bitmap&(uint64(1)<<ago) != 0
	}
}

// Commit records an authenticated sequence number in the sliding window and
// reports whether it was newly accepted (false if already committed or stale).
func (f *dupFilter) Commit(seq uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.inited {
		f.inited = true
		f.maxSeq = seq
		f.bitmap = 1
		return true
	}
	diff := int32(seq - f.maxSeq)
	switch {
	case diff > 0:
		shift := uint32(diff)
		if shift >= 64 {
			f.bitmap = 1
		} else {
			f.bitmap = (f.bitmap << shift) | 1
		}
		f.maxSeq = seq
		return true
	case diff == 0:
		return false
	default:
		ago := f.maxSeq - seq
		if ago >= 64 {
			return false
		}
		mask := uint64(1) << ago
		if f.bitmap&mask != 0 {
			return false
		}
		f.bitmap |= mask
		return true
	}
}
