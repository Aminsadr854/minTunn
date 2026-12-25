package dpi

import "encoding/binary"

// FEC implements 2+1 XOR parity for the rudp-fec profile: every two data packets
// are followed by one parity packet, so any single loss in a group is recovered
// without retransmission. Group 0 is reserved for unprotected packets (keepalives).

const (
	fecSlots         = 64
	fecMaxSize       = 9300
	fecMaxParitySize = fecMaxSize + 4

	fecEmpty byte = ShardParity + 1
	fecDone  byte = ShardParity + 2
)

// FECEncoder tracks the current group on the sending side. Not safe for concurrent use.
type FECEncoder struct {
	group   uint32
	shard   byte
	prev    [fecMaxSize]byte
	prevLen int
}

// Next returns the group and shard for the next data packet.
func (e *FECEncoder) Next() (group uint32, shard byte) {
	if e.group == 0 {
		e.group = 1
	}
	return e.group, e.shard
}

// Commit records the data packet just sent. When it closes a group it writes the parity
// payload into dst and returns it together with its group; otherwise it returns nil.
func (e *FECEncoder) Commit(ct, dst []byte) (parity []byte, group uint32) {
	if len(ct) > fecMaxSize {
		// Too large to protect: close the group without parity.
		e.shard, e.prevLen = ShardData0, 0
		e.advance()
		return nil, 0
	}
	if e.shard == ShardData0 {
		e.prevLen = copy(e.prev[:], ct)
		e.shard = ShardData1
		return nil, 0
	}
	if cap(dst) < 4+max(e.prevLen, len(ct)) {
		e.shard, e.prevLen = ShardData0, 0
		e.advance()
		return nil, 0
	}
	group = e.group
	parity = PutXORParity(dst, e.prev[:e.prevLen], ct)
	e.shard = ShardData0
	e.prevLen = 0
	e.advance()
	return parity, group
}

func (e *FECEncoder) advance() {
	e.group++
	if e.group == 0 {
		e.group = 1
	}
}

type fecSlot struct {
	group uint32
	shard byte
	buf   []byte
}

func (s *fecSlot) store(shard byte, payload []byte) {
	if len(payload) > cap(s.buf) {
		capacity := max(len(payload), 256, 2*cap(s.buf))
		s.buf = make([]byte, len(payload), min(capacity, fecMaxParitySize))
	} else {
		s.buf = s.buf[:len(payload)]
	}
	copy(s.buf, payload)
	s.shard = shard
}

// FECDecoder rebuilds lost data packets. Not safe for concurrent use.
// A decoder must not be copied after first use.
type FECDecoder struct {
	slots [fecSlots]fecSlot
	rec   *[fecMaxSize]byte
}

func (d *FECDecoder) slot(group uint32) *fecSlot {
	s := &d.slots[group%fecSlots]
	if s.group != group {
		s.group, s.shard = group, fecEmpty
	}
	return s
}

func (d *FECDecoder) recover(s *fecSlot, known []byte, shard byte, parity []byte) []byte {
	if d.rec == nil {
		d.rec = new([fecMaxSize]byte)
	}
	recovered, err := RecoverXOR(d.rec[:0], known, shard == ShardData0, parity)
	if err != nil {
		return nil
	}
	s.shard = fecDone
	return recovered
}

// OnData records a received data shard. It returns a recovered packet for the other
// shard when that one was lost and the parity is already here; otherwise nil.
// The returned slice is valid until the next call.
func (d *FECDecoder) OnData(group uint32, shard byte, ct []byte) []byte {
	if group == 0 || shard > ShardData1 || len(ct) > fecMaxSize {
		return nil
	}
	s := d.slot(group)
	switch s.shard {
	case fecEmpty:
		s.store(shard, ct)
	case shard:
		// Ignore duplicate shard rather than overwriting buffered bytes.
	case ShardParity:
		return d.recover(s, ct, shard, s.buf)
	case ShardData0, ShardData1:
		s.shard = fecDone
	}
	return nil
}

// OnParity records a parity shard and returns the recovered packet if exactly one
// data shard of the group arrived; otherwise nil. The returned slice is valid
// until the next call.
func (d *FECDecoder) OnParity(group uint32, parity []byte) []byte {
	recovered, _ := d.onParity(group, parity)
	return recovered
}

func (d *FECDecoder) onParity(group uint32, parity []byte) ([]byte, byte) {
	if group == 0 || len(parity) < 4 || len(parity) > fecMaxParitySize {
		return nil, 0
	}
	lenA := int(binary.BigEndian.Uint16(parity[0:2]))
	lenB := int(binary.BigEndian.Uint16(parity[2:4]))
	if max(lenA, lenB) != len(parity)-4 || max(lenA, lenB) > fecMaxSize {
		return nil, 0
	}
	s := d.slot(group)
	switch s.shard {
	case fecEmpty:
		s.store(ShardParity, parity)
	case ShardParity:
		// Ignore duplicate parity rather than overwriting buffered bytes.
	case ShardData0, ShardData1:
		shard := s.shard
		return d.recover(s, s.buf, shard, parity), shard ^ 1
	}
	return nil, 0
}
