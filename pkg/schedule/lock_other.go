//go:build !unix

package schedule

import "sync"

var cronMu sync.Mutex

func lockCrontab() (func(), error) {
	cronMu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() { cronMu.Unlock() })
	}, nil
}
