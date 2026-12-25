//go:build linux

package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The UDP-Crypt data path is syscall bound: one read and one sendto per
// packet. Batching moves up to batchSize packets per system call in both
// directions: a drain of the TUN queue followed by one sendmmsg, and one
// recvmmsg followed by the TUN writes.
const (
	batchSize = 32
	batching  = true
)

// mmsghdr matches Linux struct mmsghdr on both 32-bit (arm) and 64-bit
// (amd64, arm64) architectures: Go aligns struct size to unix.Msghdr's
// alignment automatically (32 bytes on 32-bit, 64 bytes on 64-bit).
type mmsghdr struct {
	hdr unix.Msghdr
	n   uint32
}

// Compile-time ABI check: sizeof(struct mmsghdr) == sizeof(struct msghdr) + alignof(struct msghdr)
// (32 bytes on 32-bit arm, 64 bytes on 64-bit amd64/arm64).
const (
	_ = uint(unsafe.Sizeof(mmsghdr{}) - (unsafe.Sizeof(unix.Msghdr{}) + unsafe.Alignof(unix.Msghdr{})))
	_ = uint((unsafe.Sizeof(unix.Msghdr{}) + unsafe.Alignof(unix.Msghdr{})) - unsafe.Sizeof(mmsghdr{}))
)

// devBatchReader reads every packet the TUN queue holds, up to len(bufs),
// waiting only when it is empty.
type devBatchReader struct{ rc syscall.RawConn }

func newDevBatchReader(dev *os.File) (*devBatchReader, error) {
	rc, err := dev.SyscallConn()
	if err != nil {
		return nil, err
	}
	return &devBatchReader{rc: rc}, nil
}

func (r *devBatchReader) read(bufs [][]byte, sizes []int) (int, error) {
	limit := min(len(bufs), len(sizes))
	if limit == 0 {
		return 0, nil
	}
	n := 0
	var rerr error
	err := r.rc.Read(func(fd uintptr) bool {
		for n < limit {
			m, err := unix.Read(int(fd), bufs[n])
			if err == unix.EAGAIN {
				return n > 0
			}
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				rerr = err
				return true
			}
			sizes[n] = m
			n++
		}
		return true
	})
	if n > 0 {
		return n, nil
	}
	if rerr != nil {
		return 0, rerr
	}
	return 0, err
}

type udpBatch struct {
	rc     syscall.RawConn
	hdrs   []mmsghdr
	iovs   []unix.Iovec
	names  []unix.RawSockaddrInet4
	ctrl   [][]byte
	msgEnd []int // exclusive packet index in chunk for each mmsghdr
	// gso sends a run of equal-size packets as one datagram that the kernel
	// splits (UDP_SEGMENT, Linux 4.18): one trip down the stack instead of one
	// per packet. Off after the first send the kernel refuses.
	gso bool
	// gro has the kernel hand over runs of same-size datagrams from one sender
	// as one buffer (UDP_GRO, Linux 5.0), split again in recv's caller.
	gro       bool
	groProbed bool
	rctrl     [][]byte
}

const (
	solUDP      = 17  // SOL_UDP
	udpSegment  = 103 // UDP_SEGMENT
	udpGRO      = 104 // UDP_GRO
	gsoMaxSegs  = 64  // UDP_MAX_SEGMENTS on older kernels
	gsoMaxBytes = 65000
)

func enableSocketGRO(conn *net.UDPConn) bool {
	rc, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var sockErr error
	ctrlErr := rc.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), solUDP, udpGRO, 1)
	})
	return ctrlErr == nil && sockErr == nil
}

func newUDPBatch(conn *net.UDPConn) (*udpBatch, error) {
	return newUDPBatchInit(conn, false, false)
}

func newUDPBatchWithGRO(conn *net.UDPConn, gro bool) (*udpBatch, error) {
	return newUDPBatchInit(conn, gro, true)
}

func newUDPBatchInit(conn *net.UDPConn, gro, groProbed bool) (*udpBatch, error) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	b := &udpBatch{
		rc:        rc,
		hdrs:      make([]mmsghdr, batchSize),
		iovs:      make([]unix.Iovec, batchSize),
		names:     make([]unix.RawSockaddrInet4, batchSize),
		ctrl:      make([][]byte, batchSize),
		msgEnd:    make([]int, batchSize),
		gro:       gro,
		groProbed: groProbed,
	}
	for i := range b.ctrl {
		b.ctrl[i] = make([]byte, unix.CmsgSpace(2))
	}
	if gro {
		b.rctrl = make([][]byte, batchSize)
		for i := range b.rctrl {
			b.rctrl[i] = make([]byte, unix.CmsgSpace(4))
		}
	}
	b.gso = gsoSupported(rc)
	return b, nil
}

// gsoSupported asks the socket for UDP_SEGMENT, which kernels without UDP GSO
// do not know.
func gsoSupported(rc syscall.RawConn) bool {
	var sockErr error
	ctrlErr := rc.Control(func(fd uintptr) {
		_, sockErr = unix.GetsockoptInt(int(fd), solUDP, udpSegment)
	})
	return ctrlErr == nil && sockErr == nil
}

// enableGRO turns on UDP_GRO for this socket if it has not already been
// configured at socket open time. Every reader of the socket must take buffers
// of up to 64 KiB and split them with segs from recv.
func (b *udpBatch) enableGRO() bool {
	if b.groProbed {
		return b.gro
	}
	b.groProbed = true
	var sockErr error
	ctrlErr := b.rc.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), solUDP, udpGRO, 1)
	})
	if ctrlErr != nil || sockErr != nil {
		return false
	}
	b.gro = true
	b.rctrl = make([][]byte, batchSize)
	for i := range b.rctrl {
		b.rctrl[i] = make([]byte, unix.CmsgSpace(4))
	}
	return true
}

// setSegment puts a UDP_SEGMENT control message of size into b.ctrl[i].
func (b *udpBatch) setSegment(h *unix.Msghdr, i, size int) {
	c := b.ctrl[i]
	cm := (*unix.Cmsghdr)(unsafe.Pointer(&c[0]))
	cm.Level = solUDP
	cm.Type = udpSegment
	cm.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(c[unix.CmsgLen(0):], uint16(size))
	h.Control = &c[0]
	h.SetControllen(len(c))
}

func setIov(iov *unix.Iovec, b []byte) {
	if len(b) > 0 {
		iov.Base = &b[0]
	} else {
		iov.Base = nil
	}
	iov.SetLen(len(b))
}

// send writes all pkts to peer with as few sendmmsg calls as the socket allows.
// Inputs larger than batchSize are chunked safely.
func (b *udpBatch) send(pkts [][]byte, peer netip.AddrPort) error {
	if len(pkts) == 0 {
		return nil
	}
	addr := peer.Addr().Unmap()
	if !addr.Is4() {
		return errors.New("batch send needs an IPv4 peer")
	}
	var sa unix.RawSockaddrInet4
	sa.Family = unix.AF_INET
	sa.Addr = addr.As4()
	p := (*[2]byte)(unsafe.Pointer(&sa.Port))
	p[0], p[1] = byte(peer.Port()>>8), byte(peer.Port())
	for off := 0; off < len(pkts); off += batchSize {
		chunk := pkts[off:min(off+batchSize, len(pkts))]
		if err := b.sendChunk(chunk, &sa); err != nil {
			return err
		}
	}
	return nil
}

func (b *udpBatch) sendChunk(pkts [][]byte, sa *unix.RawSockaddrInet4) error {
	for i, pkt := range pkts {
		setIov(&b.iovs[i], pkt)
	}
	msgs := b.build(pkts, sa)
	sent, err := b.sendmmsg(msgs)
	if b.gso && (errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL)) {
		// The kernel or the device would not segment: go per packet from now on,
		// skipping packets already transmitted before the error.
		b.gso = false
		skip := 0
		if sent > 0 && sent <= msgs {
			skip = b.msgEnd[sent-1]
		}
		rem := pkts[skip:]
		if len(rem) == 0 {
			return nil
		}
		for i, pkt := range rem {
			setIov(&b.iovs[i], pkt)
		}
		_, err = b.sendmmsg(b.build(rem, sa))
		return err
	}
	return err
}

// build fills b.hdrs for pkts (whose iovecs are set) and returns how many
// messages they make: one per packet, or with GSO one per run of packets of
// the same size (the last of a run may be shorter).
func (b *udpBatch) build(pkts [][]byte, sa *unix.RawSockaddrInet4) int {
	msgs := 0
	for i := 0; i < len(pkts); {
		j := i + 1
		if b.gso {
			size, total := len(pkts[i]), len(pkts[i])
			for j < len(pkts) && j-i < gsoMaxSegs && len(pkts[j]) <= size && total+len(pkts[j]) <= gsoMaxBytes {
				total += len(pkts[j])
				j++
				if len(pkts[j-1]) < size {
					break // a shorter packet ends the run
				}
			}
		}
		b.names[msgs] = *sa
		h := &b.hdrs[msgs].hdr
		*h = unix.Msghdr{}
		h.Name = (*byte)(unsafe.Pointer(&b.names[msgs]))
		h.Namelen = unix.SizeofSockaddrInet4
		h.Iov = &b.iovs[i]
		h.SetIovlen(j - i)
		if j-i > 1 {
			b.setSegment(h, msgs, len(pkts[i]))
		}
		b.msgEnd[msgs] = j
		msgs++
		i = j
	}
	return msgs
}

// sendmmsg sends the first msgs messages of b.hdrs and returns how many were sent.
func (b *udpBatch) sendmmsg(msgs int) (int, error) {
	sent := 0
	var serr error
	err := b.rc.Write(func(fd uintptr) bool {
		for sent < msgs {
			n, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, fd, uintptr(unsafe.Pointer(&b.hdrs[sent])), uintptr(msgs-sent), 0, 0, 0)
			if errno == unix.EAGAIN {
				return false
			}
			if errno == unix.EINTR {
				continue
			}
			if errno != 0 {
				serr = errno
				return true
			}
			if n == 0 {
				serr = io.ErrShortWrite
				return true
			}
			sent += int(n)
		}
		return true
	})
	if serr != nil {
		return sent, serr
	}
	return sent, err
}

// recv fills bufs from one recvmmsg and returns how many arrived, their sizes
// and their sources.
func (b *udpBatch) recv(bufs [][]byte, sizes, segs []int, srcs []netip.AddrPort) (int, error) {
	limit := min(len(bufs), len(sizes), len(segs), len(srcs), batchSize)
	if limit == 0 {
		return 0, nil
	}
	for i := 0; i < limit; i++ {
		setIov(&b.iovs[i], bufs[i])
		h := &b.hdrs[i].hdr
		*h = unix.Msghdr{}
		h.Name = (*byte)(unsafe.Pointer(&b.names[i]))
		h.Namelen = unix.SizeofSockaddrInet4
		h.Iov = &b.iovs[i]
		h.SetIovlen(1)
		if b.gro {
			h.Control = &b.rctrl[i][0]
			h.SetControllen(len(b.rctrl[i]))
		}
		b.hdrs[i].n = 0
	}
	got := 0
	var rerr error
	err := b.rc.Read(func(fd uintptr) bool {
		for {
			n, _, errno := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&b.hdrs[0])), uintptr(limit), unix.MSG_DONTWAIT, 0, 0)
			if errno == unix.EAGAIN {
				return false
			}
			if errno == unix.EINTR {
				continue
			}
			if errno != 0 {
				rerr = errno
				return true
			}
			got = int(n)
			return true
		}
	})
	if rerr != nil {
		return 0, rerr
	}
	if err != nil {
		return 0, err
	}
	for i := 0; i < got; i++ {
		sizes[i] = int(b.hdrs[i].n)
		segs[i] = 0
		if b.gro && b.hdrs[i].hdr.Controllen > 0 {
			segs[i] = groSize(b.rctrl[i][:int(b.hdrs[i].hdr.Controllen)])
		}
		sa := &b.names[i]
		p := (*[2]byte)(unsafe.Pointer(&sa.Port))
		srcs[i] = netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), uint16(p[0])<<8|uint16(p[1]))
	}
	return got, nil
}

// groSize reads the segment size from a UDP_GRO control message, 0 if none.
func groSize(ctrl []byte) int {
	msgs, err := unix.ParseSocketControlMessage(ctrl)
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		if m.Header.Level == solUDP && m.Header.Type == udpGRO && len(m.Data) >= 2 {
			if len(m.Data) >= 4 {
				return int(int32(binary.NativeEndian.Uint32(m.Data[:4])))
			}
			return int(binary.NativeEndian.Uint16(m.Data[:2]))
		}
	}
	return 0
}
