//go:build unix

package sysinfo

import "syscall"

func diskUsage() (used, total uint64) {
	var fs syscall.Statfs_t
	if syscall.Statfs("/", &fs) == nil && fs.Bsize > 0 {
		bsize := uint64(fs.Bsize)
		total = fs.Blocks * bsize
		if fs.Blocks >= fs.Bfree {
			used = (fs.Blocks - fs.Bfree) * bsize
		}
	}
	return used, total
}
