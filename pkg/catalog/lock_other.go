//go:build !unix

package catalog

import (
	"os"
	"path/filepath"
	"sync"
)

var (
	storeLocksMu sync.Mutex
	storeLocks   = map[string]*sync.Mutex{}
)

// LockStore serializes store transactions in-process on platforms without flock.
func LockStore(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := filepath.Clean(dir)
	storeLocksMu.Lock()
	mu := storeLocks[key]
	if mu == nil {
		mu = &sync.Mutex{}
		storeLocks[key] = mu
	}
	storeLocksMu.Unlock()
	mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			mu.Unlock()
		})
	}, nil
}
