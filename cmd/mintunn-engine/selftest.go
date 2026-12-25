package main

import (
	"bytes"
	"fmt"

	"mintunn/pkg/crypto"
	"mintunn/pkg/dpi"
	"mintunn/pkg/eoip"
)

func runSelfTest() error {
	const sec = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
	tx, err := crypto.NewFastAEAD(sec, "iran>kharej")
	if err != nil {
		return fmt.Errorf("init tx AEAD: %w", err)
	}
	rx, err := crypto.NewFastAEAD(sec, "iran>kharej")
	if err != nil {
		return fmt.Errorf("init rx AEAD: %w", err)
	}
	msg := []byte("probe-packet")
	for _, prof := range dpi.AllProfiles {
		a, err := dpi.NewFramer(prof, sec)
		if err != nil {
			return fmt.Errorf("%s: init sender framer: %w", prof, err)
		}
		b, err := dpi.NewFramer(prof, sec)
		if err != nil {
			return fmt.Errorf("%s: init receiver framer: %w", prof, err)
		}
		ct, err := b.Unwrap(a.Wrap(tx.Seal(nil, msg, 16)))
		if err != nil {
			return fmt.Errorf("%s: %w", prof, err)
		}
		if pt, err := rx.Open(nil, ct); err != nil || !bytes.Equal(pt, msg) {
			return fmt.Errorf("%s: decrypt failed: %v", prof, err)
		}
	}
	if id, out, err := eoip.Decode(eoip.Encode(100, msg)); err != nil || id != 100 || !bytes.Equal(out, msg) {
		return fmt.Errorf("eoip framing failed")
	}
	return nil
}
