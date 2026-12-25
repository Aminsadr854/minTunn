package main

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"
)

// tsoPacket builds a TCP super-packet as the kernel hands it over with TSO:
// partial TCP checksum, total length of the whole packet.
func tsoPacket(t testing.TB, v6 bool, payload []byte, flags byte, seq uint32) ([]byte, vnetHdr) {
	t.Helper()
	iphlen := 20
	if v6 {
		iphlen = 40
	}
	opts := []byte{1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2} // NOP NOP timestamps
	tcphlen := 20 + len(opts)
	p := make([]byte, iphlen+tcphlen+len(payload))
	if v6 {
		p[0] = 0x60
		binary.BigEndian.PutUint16(p[4:], uint16(len(p)-40))
		p[6], p[7] = 6, 64
		copy(p[8:24], bytes.Repeat([]byte{0xfd}, 16))
		copy(p[24:40], bytes.Repeat([]byte{0xfe}, 16))
	} else {
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		binary.BigEndian.PutUint16(p[4:], 100)
		p[6] = 0x40
		p[8], p[9] = 64, 6
		copy(p[12:16], []byte{10, 10, 0, 1})
		copy(p[16:20], []byte{10, 10, 0, 2})
		ipv4HeaderChecksum(p, 20)
	}
	tc := p[iphlen:]
	binary.BigEndian.PutUint16(tc[0:], 40000)
	binary.BigEndian.PutUint16(tc[2:], 5201)
	binary.BigEndian.PutUint32(tc[4:], seq)
	binary.BigEndian.PutUint32(tc[8:], 777)
	tc[12] = byte(tcphlen/4) << 4
	tc[13] = flags
	binary.BigEndian.PutUint16(tc[14:], 501)
	copy(tc[20:], opts)
	copy(tc[tcphlen:], payload)
	binary.BigEndian.PutUint16(tc[16:], csumFold(pseudoSum(p, 6, len(tc))))
	gso := uint8(gsoTCPv4)
	if v6 {
		gso = gsoTCPv6
	}
	return p, vnetHdr{flags: vnetFlagNeedsCsum, gsoType: gso, hdrLen: uint16(iphlen + tcphlen),
		gsoSize: 1348, csumStart: uint16(iphlen), csumOffset: 16}
}

func checksumsValid(t *testing.T, p []byte) {
	t.Helper()
	iphlen := 40
	if p[0]>>4 == 4 {
		iphlen = int(p[0]&0xf) * 4
		if csumFold(csumAdd(0, p[:iphlen])) != 0xffff {
			t.Fatal("bad IPv4 header checksum")
		}
	}
	if csumFold(csumAdd(pseudoSum(p, 6, len(p)-iphlen), p[iphlen:])) != 0xffff {
		t.Fatal("bad TCP checksum")
	}
}

func segmentAll(t *testing.T, p []byte, h vnetHdr) [][]byte {
	t.Helper()
	var segs [][]byte
	if !segment(p, h, make([]byte, batchPacket), func(s []byte) { segs = append(segs, append([]byte(nil), s...)) }) {
		t.Fatal("segment refused the packet")
	}
	return segs
}

func TestSegmentCutsSuperPacket(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		payload := make([]byte, 5000)
		rand.Read(payload)
		p, h := tsoPacket(t, v6, payload, tcpACK|tcpPSH|tcpFIN, 1000)
		segs := segmentAll(t, p, h)
		if len(segs) != 4 { // 1348*3 + 956
			t.Fatalf("v6=%v: %d segments, want 4", v6, len(segs))
		}
		var got []byte
		for i, s := range segs {
			checksumsValid(t, s)
			iphlen := int(h.csumStart)
			tc := s[iphlen:]
			if seq := binary.BigEndian.Uint32(tc[4:]); seq != 1000+uint32(i*1348) {
				t.Fatalf("segment %d seq %d", i, seq)
			}
			last := i == len(segs)-1
			if (tc[13]&(tcpPSH|tcpFIN) != 0) != last {
				t.Fatalf("segment %d flags %#x", i, tc[13])
			}
			got = append(got, s[h.hdrLen:]...)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("v6=%v: payload changed", v6)
		}
	}
}

func TestSegmentCompletesPartialChecksum(t *testing.T) {
	p, h := tsoPacket(t, false, []byte("small"), tcpACK, 1)
	h.gsoType = gsoNone
	segs := segmentAll(t, p, h)
	if len(segs) != 1 {
		t.Fatalf("%d packets", len(segs))
	}
	checksumsValid(t, segs[0])
}

// receive runs packets through a coalescer as the receive path does, and
// returns what it wrote, each cut back into segments with the vnet header.
func receive(t *testing.T, pkts [][]byte) (writes int, out [][]byte) {
	t.Helper()
	c := newCoalescer(func(b []byte) {
		writes++
		h := parseVnetHdr(b)
		p := append([]byte(nil), b[vnetHdrLen:]...)
		if h.gsoType != gsoNone {
			if int(h.hdrLen) > len(p) || h.flags&vnetFlagNeedsCsum == 0 {
				t.Fatalf("bad vnet header %+v", h)
			}
		}
		out = append(out, segmentAll(t, p, h)...)
	})
	for _, p := range pkts {
		full := append(make([]byte, 16), p...)
		c.add(full, 16)
	}
	c.flushAll()
	return writes, out
}

func TestCoalesceRoundTrip(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		payload := make([]byte, 20000)
		rand.Read(payload)
		p, h := tsoPacket(t, v6, payload, tcpACK|tcpPSH, 5)
		segs := segmentAll(t, p, h)
		writes, out := receive(t, segs)
		if writes != 1 {
			t.Fatalf("v6=%v: %d writes, want 1", v6, writes)
		}
		if len(out) != len(segs) {
			t.Fatalf("v6=%v: %d segments back, want %d", v6, len(out), len(segs))
		}
		for i := range segs {
			if !bytes.Equal(out[i], segs[i]) {
				t.Fatalf("v6=%v: segment %d differs after the round trip", v6, i)
			}
		}
	}
}

func TestCoalesceKeepsOrderAndGaps(t *testing.T) {
	payload := make([]byte, 1348*4)
	rand.Read(payload)
	p, h := tsoPacket(t, false, payload, tcpACK, 0)
	segs := segmentAll(t, p, h)
	fin, _ := tsoPacket(t, false, nil, tcpACK|tcpFIN, uint32(len(payload)))
	udp := []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 10, 0, 1, 10, 10, 0, 2, 0, 53, 0, 53, 0, 8, 0, 0}

	// A missing segment splits the run; FIN and UDP are written as they are,
	// FIN after the data of its flow.
	in := [][]byte{segs[0], segs[1], segs[3], udp, fin}
	var order [][]byte
	c := newCoalescer(func(b []byte) {
		h := parseVnetHdr(b)
		p := append([]byte(nil), b[vnetHdrLen:]...)
		order = append(order, segmentAll(t, p, h)...)
	})
	for _, p := range in {
		c.add(append(make([]byte, 16), p...), 16)
	}
	c.flushAll()
	var tcp [][]byte
	for _, p := range order {
		if p[9] == 6 {
			tcp = append(tcp, p)
		}
	}
	want := [][]byte{segs[0], segs[1], segs[3], fin}
	if len(tcp) != len(want) {
		t.Fatalf("%d TCP packets out, want %d", len(tcp), len(want))
	}
	for i := range want {
		if !bytes.Equal(tcp[i][:len(want[i])], want[i]) {
			t.Fatalf("TCP packet %d out of order or changed", i)
		}
	}
	if len(order) != 5 {
		t.Fatalf("%d packets out, want 5", len(order))
	}
}

func TestOffloadChecksumAgainstReference(t *testing.T) {
	data := make([]byte, 65537)
	rand.New(rand.NewSource(42)).Read(data)
	for _, n := range []int{0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 1349, 1500, 65535} {
		for _, offset := range []int{0, 1} {
			p := data[offset : offset+n]
			var want uint64 = 0x1cafe
			for i, b := range p {
				if i%2 == 0 {
					want += uint64(b) << 8
				} else {
					want += uint64(b)
				}
			}
			if got := csumFold(csumAdd(0x1cafe, p)); got != csumFold(want) {
				t.Fatalf("size %d offset %d: checksum %x, want %x", n, offset, got, csumFold(want))
			}
		}
	}
}

func BenchmarkTUNSegment(b *testing.B) {
	p, h := tsoPacket(b, false, make([]byte, 60<<10), tcpACK, 1)
	scratch := make([]byte, batchPacket)
	b.SetBytes(int64(len(p)))
	b.ReportAllocs()
	for b.Loop() {
		if !segment(p, h, scratch, func([]byte) {}) {
			b.Fatal("segment refused packet")
		}
	}
}

func TestCoalesceRejectsBadChecksumsAndReservedBits(t *testing.T) {
	payload := make([]byte, 1348*2)
	rand.Read(payload)
	p, h := tsoPacket(t, false, payload, tcpACK, 100)
	segs := segmentAll(t, p, h)

	checkUnmerged := func(name string, mutated []byte) {
		t.Helper()
		var outputs [][]byte
		c := newCoalescer(func(b []byte) {
			outputs = append(outputs, bytes.Clone(b))
		})
		c.add(append(make([]byte, 16), segs[0]...), 16)
		c.add(append(make([]byte, 16), mutated...), 16)
		c.flushAll()
		if len(outputs) != 2 {
			t.Fatalf("%s: got %d writes, want 2 unmerged writes", name, len(outputs))
		}
		if parseVnetHdr(outputs[1]).flags&vnetFlagNeedsCsum != 0 {
			t.Fatalf("%s: invalid segment marked NEEDS_CSUM", name)
		}
	}

	badIP := bytes.Clone(segs[1])
	badIP[10] ^= 0xff // corrupt IPv4 header checksum
	checkUnmerged("bad-ipv4-csum", badIP)

	badTCP := bytes.Clone(segs[1])
	badTCP[len(badTCP)-1] ^= 0xff // corrupt TCP payload -> bad TCP checksum
	checkUnmerged("bad-tcp-csum", badTCP)

	reservedBit := bytes.Clone(segs[1])
	reservedBit[20+12] |= 0x01 // non-zero low nibble (NS/AE bit)
	// Recompute valid TCP checksum so only the reserved-bit rule blocks merging.
	reservedBit[20+16], reservedBit[20+17] = 0, 0
	binary.BigEndian.PutUint16(reservedBit[20+16:], ^csumFold(csumAdd(pseudoSum(reservedBit, 6, len(reservedBit)-20), reservedBit[20:])))
	checkUnmerged("tcp-reserved-bit", reservedBit)
}

func TestSegmentRejectsNonIPv6ForGSOTCPv6(t *testing.T) {
	p, h := tsoPacket(t, true, make([]byte, 3000), tcpACK, 1)
	p[0] = 0x50 // invalid IP version 5 with gsoTCPv6
	if segment(p, h, make([]byte, batchPacket), func([]byte) {}) {
		t.Fatal("segment accepted non-IPv6 packet for gsoTCPv6")
	}
}

func TestCompleteChecksumIPv6ExtHeaderUDP(t *testing.T) {
	// IPv6 (40B) + Hop-by-Hop ext hdr (8B, next=17) + UDP (8B) whose checksum sums to 0.
	pkt := make([]byte, 40+8+8)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], 16)
	pkt[6] = 0 // Hop-by-Hop
	pkt[7] = 64
	pkt[40] = 17 // next header = UDP
	pkt[41] = 0  // ext hdr len = (0+1)*8 = 8
	udp := pkt[48:]
	binary.BigEndian.PutUint16(udp[0:2], 5000)
	binary.BigEndian.PutUint16(udp[2:4], 5000)
	binary.BigEndian.PutUint16(udp[4:6], 8)
	// Choose partial checksum field such that total 1's-complement sum over udp[:] is 0xffff => ^sum == 0.
	sum := csumFold(csumAdd(0, udp))
	binary.BigEndian.PutUint16(udp[6:8], ^sum)

	h := vnetHdr{flags: vnetFlagNeedsCsum, gsoType: gsoNone, csumStart: 48, csumOffset: 6}
	completeChecksum(pkt, h)
	if got := binary.BigEndian.Uint16(udp[6:8]); got != 0xffff {
		t.Fatalf("IPv6+ext UDP zero checksum = %#x, want 0xffff", got)
	}
}
