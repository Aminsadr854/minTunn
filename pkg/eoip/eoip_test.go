package eoip

import (
	"bytes"
	"testing"
)

func TestEoIPRoundTrip(t *testing.T) {
	frame := []byte("ethernet-frame")
	pkt := Encode(513, frame)
	// RouterOS stores the tunnel ID little-endian.
	if pkt[6] != 0x01 || pkt[7] != 0x02 {
		t.Fatalf("tunnel id bytes = %x %x", pkt[6], pkt[7])
	}
	id, got, err := Decode(pkt)
	if err != nil || id != 513 || !bytes.Equal(got, frame) {
		t.Fatalf("Decode = %d %q %v", id, got, err)
	}
	if _, _, err := Decode(pkt[:len(pkt)-1]); err == nil {
		t.Fatal("truncated frame accepted")
	}
}

func TestEtherIPRoundTrip(t *testing.T) {
	pkt := make([]byte, EtherIPHeaderLen+3)
	PutEtherIPHeader(pkt)
	copy(pkt[EtherIPHeaderLen:], "abc")
	got, err := DecodeEtherIP(pkt)
	if err != nil || string(got) != "abc" {
		t.Fatalf("DecodeEtherIP = %q %v", got, err)
	}
	if _, err := DecodeEtherIP([]byte{0x40, 0}); err == nil {
		t.Fatal("wrong version accepted")
	}
	for _, bad := range [][]byte{
		nil,
		{0x30},
		{0x20, 0x00, 'a'},
		{0x31, 0x00, 'a'},
		{0x30, 0x01, 'a'},
	} {
		if _, err := DecodeEtherIP(bad); err == nil {
			t.Fatalf("invalid EtherIP packet %x accepted", bad)
		}
	}
}

func TestEoIPOverflowGuards(t *testing.T) {
	maxFrame := make([]byte, 0xffff)
	maxFrame[0] = 0xaa
	maxFrame[len(maxFrame)-1] = 0x55
	pkt := Encode(42, maxFrame)
	if pkt == nil {
		t.Fatal("Encode failed for max uint16 frame length")
	}
	id, got, err := Decode(pkt)
	if err != nil || id != 42 || !bytes.Equal(got, maxFrame) {
		t.Fatalf("Decode max frame: id=%d len=%d err=%v", id, len(got), err)
	}

	if got := Encode(42, make([]byte, 0x10000)); got != nil {
		t.Fatal("Encode accepted frame exceeding uint16 max")
	}

	for _, badLen := range []int{-1, 0x10000} {
		panicked := false
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			var hdr [HeaderLen]byte
			PutHeader(hdr[:], 1, badLen)
		}()
		if !panicked {
			t.Fatalf("PutHeader accepted out-of-range length %d without panicking", badLen)
		}
	}
}
