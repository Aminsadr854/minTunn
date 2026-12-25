package tunnel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mintunn/pkg/streamtls"
	"os"
	"strings"
	"time"

	"mintunn/pkg/catalog"
	"mintunn/pkg/version"
)

const (
	BackupFormatV1  = "mintunn-backup/1"
	BackupFormatV2  = "mintunn-backup/2"
	MaxBackupBytes  = 4 << 20
	MaxBackupTunnel = 256
)

// TrafficEntry stores cumulative RX/TX bytes for a tunnel or archived ledger.
type TrafficEntry struct {
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

// BackupFile is the portable JSON archive exported and imported by the Web
// Panel, Telegram Bot, and CLI. Version 2 includes persistent per-tunnel and
// archived cumulative traffic totals; version 1 backups remain fully readable.
type BackupFile struct {
	Format   string                  `json:"format"`
	Version  string                  `json:"version"`
	Created  time.Time               `json:"created"`
	Tunnels  []catalog.TunnelConfig  `json:"tunnels"`
	Traffic  map[string]TrafficEntry `json:"traffic,omitempty"`
	Archived TrafficEntry            `json:"archived,omitempty"`
	Total    TrafficEntry            `json:"total,omitempty"`
}

// RestoreResult summarizes what RestoreBackup did.
type RestoreResult struct {
	Created        []string `json:"created"`
	Overwritten    []string `json:"overwritten,omitempty"`
	Skipped        []string `json:"skipped"`
	Failed         []string `json:"failed"`
	RestoredRx     uint64   `json:"restored_rx"`
	RestoredTx     uint64   `json:"restored_tx"`
	TotalCumRx     uint64   `json:"total_cum_rx"`
	TotalCumTx     uint64   `json:"total_cum_tx"`
	BackupVersion  string   `json:"backup_version,omitempty"`
	TrafficEntries int      `json:"traffic_entries"`
}

// CreateBackup checkpoints live tunnel traffic and encodes all tunnels plus
// their persistent cumulative traffic counters into a mintunn-backup/2 JSON blob.
func CreateBackup(storeDir string) ([]byte, BackupFile, error) {
	st, err := catalog.LoadStore(storeDir)
	if err != nil {
		return nil, BackupFile{}, err
	}
	now := time.Now().UTC()
	tunnels := st.Tunnels
	if tunnels == nil {
		tunnels = []catalog.TunnelConfig{}
	}
	traffic := make(map[string]TrafficEntry, len(tunnels))
	var sumRx, sumTx uint64
	for _, tc := range tunnels {
		_ = CheckpointTraffic(tc.Name)
		rx, tx := TrafficTotal(tc.Name)
		traffic[tc.Name] = TrafficEntry{RxBytes: rx, TxBytes: tx}
		sumRx += rx
		sumTx += tx
	}
	bf := BackupFile{
		Format:   BackupFormatV2,
		Version:  version.Version,
		Created:  now,
		Tunnels:  tunnels,
		Traffic:  traffic,
		Archived: TrafficEntry{RxBytes: st.ArchivedRx, TxBytes: st.ArchivedTx},
		Total:    TrafficEntry{RxBytes: sumRx + st.ArchivedRx, TxBytes: sumTx + st.ArchivedTx},
	}
	data, err := json.MarshalIndent(bf, "", "  ")
	if err != nil {
		return nil, BackupFile{}, err
	}
	data = append(data, '\n')
	return data, bf, nil
}

// ParseBackup decodes and validates a mintunn-backup/1 or mintunn-backup/2 file.
func ParseBackup(data []byte) (BackupFile, error) {
	if len(data) == 0 || len(data) > MaxBackupBytes {
		return BackupFile{}, errors.New("backup file is empty or exceeds size limit")
	}
	var bf BackupFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bf); err != nil {
		return BackupFile{}, errors.New("not a valid minTunn backup file")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return BackupFile{}, errors.New("backup file contains trailing data")
	}
	if bf.Format != BackupFormatV1 && bf.Format != BackupFormatV2 {
		return BackupFile{}, fmt.Errorf("unsupported backup format %q", bf.Format)
	}
	if len(bf.Tunnels) > MaxBackupTunnel {
		return BackupFile{}, errors.New("the backup holds too many tunnels")
	}
	return bf, nil
}

// RestoreBackup imports tunnels and their persistent traffic usage from data.
// When overwrite is false, existing tunnels with the same name are left intact.
// When overwrite is true, existing same-name tunnels are updated (including
// index/port swaps across overwritten tunnels) and their traffic counters are
// restored from the backup as well.
func RestoreBackup(storeDir string, data []byte, overwrite bool) (RestoreResult, error) {
	bf, err := ParseBackup(data)
	if err != nil {
		return RestoreResult{}, err
	}
	res := RestoreResult{
		Created:       []string{},
		Overwritten:   []string{},
		Skipped:       []string{},
		Failed:        []string{},
		BackupVersion: bf.Version,
	}
	err = catalog.WithStoreLock(storeDir, func() error {
		st, err := catalog.LoadStore(storeDir)
		if err != nil {
			return err
		}
		// Verify all listener identities before the first write or service stop.
		for _, tc := range bf.Tunnels {
			if _, exists := st.Find(SanitizeName(tc.Name)); exists && !overwrite {
				continue
			}
			method, _ := catalog.LookupMethod(tc.Method)
			if !tc.StreamTLS && method.Name != catalog.MethodQUICDatagram {
				continue
			}
			// Older backups can omit Reverse. Save derives it from DirectL4.
			if err := Normalize(&tc, nil); err != nil {
				return fmt.Errorf("validate protected tunnel %q: %w", tc.Name, err)
			}
			if !IsPassivePeer(tc) {
				continue
			}
			if err := checkRestoreIdentity(st.Dir, tc); err != nil {
				return err
			}
		}

		type restoreItem struct {
			origName  string
			cleanName string
			tc        catalog.TunnelConfig
			old       catalog.TunnelConfig
			exists    bool
		}

		// Phase 1: preflight candidates against non-overwritten tunnels + merged set,
		// so overwrite == true handles index/port swaps cleanly.
		eligibleOverwrite := map[string]bool{}
		seenInBackup := map[string]bool{}
		var candidates []restoreItem
		for _, tc := range bf.Tunnels {
			origName := tc.Name
			cleanName := SanitizeName(tc.Name)
			if cleanName != "" && seenInBackup[cleanName] {
				res.Failed = append(res.Failed, origName+": duplicate tunnel name in backup")
				continue
			}
			if cleanName != "" {
				seenInBackup[cleanName] = true
			}
			old, exists := st.Find(cleanName)
			if exists && !overwrite {
				res.Skipped = append(res.Skipped, origName)
				continue
			}
			if exists && old.StreamTLS && !tc.StreamTLS {
				res.Failed = append(res.Failed, origName+": "+errStreamProtectionDowngrade.Error())
				continue
			}
			if exists {
				eligibleOverwrite[cleanName] = true
			}
			candidates = append(candidates, restoreItem{
				origName:  origName,
				cleanName: cleanName,
				tc:        tc,
				old:       old,
				exists:    exists,
			})
		}

		var merged []catalog.TunnelConfig
		for _, existing := range st.Tunnels {
			if !eligibleOverwrite[existing.Name] {
				merged = append(merged, existing)
			}
		}

		var toApply []restoreItem
		for _, item := range candidates {
			cand := item.tc
			if err := Normalize(&cand, merged); err != nil {
				res.Failed = append(res.Failed, item.origName+": "+err.Error())
				if item.exists {
					delete(eligibleOverwrite, item.cleanName)
					merged = append(merged, item.old)
				}
				continue
			}
			item.tc = cand
			merged = append(merged, cand)
			toApply = append(toApply, item)
		}

		// Phase 2: stop and tear down all overwritten tunnels before writing swapped configs.
		var ready []restoreItem
		stoppedOverwrites := map[string]bool{}
		for _, item := range toApply {
			if item.exists {
				unlock, err := lockConfigChange(st.Dir, item.old.Name)
				if err != nil {
					res.Failed = append(res.Failed, item.origName+": "+err.Error())
					continue
				}
				stopErr := Stop(item.old)
				var downErr error
				if stopErr == nil {
					downErr = kernelDown(item.old.Name)
				}
				unlock()
				if stopErr != nil {
					res.Failed = append(res.Failed, item.origName+": stop existing tunnel: "+stopErr.Error())
					continue
				}
				if downErr != nil {
					res.Failed = append(res.Failed, item.origName+": "+downErr.Error())
					continue
				}
				ClearLiveProfile(item.old.Name)
				stoppedOverwrites[item.old.Name] = true
			}
			ready = append(ready, item)
		}

		// Drop successfully stopped overwritten entries from st.Tunnels before saving the
		// replacement configs so swapped indices/ports never collide with stale entries.
		if len(stoppedOverwrites) > 0 {
			kept := make([]catalog.TunnelConfig, 0, len(st.Tunnels))
			for _, t := range st.Tunnels {
				if !stoppedOverwrites[t.Name] {
					kept = append(kept, t)
				}
			}
			st.Tunnels = kept
		}

		// Phase 3: write envs, persist state.json, seed traffic, and start restored tunnels.
		var saved []catalog.TunnelConfig
		for _, item := range ready {
			tc := item.tc
			if err := saveLocked(st, &tc, true); err != nil {
				if item.exists {
					// Restore the old entry in memory and on disk if replacement save failed.
					st.Tunnels = append(st.Tunnels, item.old)
					_ = st.Save()
				}
				res.Failed = append(res.Failed, item.origName+": "+err.Error())
				continue
			}
			if item.exists {
				ClearLiveProfile(tc.Name)
				res.Overwritten = append(res.Overwritten, tc.Name)
			} else {
				res.Created = append(res.Created, tc.Name)
			}
			// Restore persistent traffic counters before starting the tunnel so the
			// live counter starts adding on top of the restored historical total.
			if tr, ok := lookupBackupTraffic(bf.Traffic, item.origName, tc.Name); ok {
				if err := SeedTraffic(tc.Name, tr.RxBytes, tr.TxBytes); err != nil {
					res.Failed = append(res.Failed, tc.Name+": traffic restore failed: "+err.Error())
				} else {
					res.RestoredRx = saturatingAdd(res.RestoredRx, tr.RxBytes)
					res.RestoredTx = saturatingAdd(res.RestoredTx, tr.TxBytes)
					res.TrafficEntries++
				}
			}
			saved = append(saved, tc)
		}

		// Preserve archived cumulative traffic (e.g. from previously removed tunnels)
		// so server-wide cumulative totals survive server migration intact.
		archivedChanged := false
		if bf.Archived.RxBytes > st.ArchivedRx {
			st.ArchivedRx = bf.Archived.RxBytes
			archivedChanged = true
		}
		if bf.Archived.TxBytes > st.ArchivedTx {
			st.ArchivedTx = bf.Archived.TxBytes
			archivedChanged = true
		}
		if archivedChanged {
			if err := st.Save(); err != nil {
				return fmt.Errorf("save archived traffic: %w", err)
			}
		}

		for _, tc := range saved {
			// Respect QuotaStopped on restored tunnels so an already-exhausted
			// tunnel does not unexpectedly resume until the user acts.
			if tc.QuotaStopped {
				continue
			}
			if err := Apply(tc); err != nil {
				res.Failed = append(res.Failed, tc.Name+": saved, but starting failed: "+err.Error())
			}
		}

		res.TotalCumRx, res.TotalCumTx = TotalTrafficAll(st)
		return nil
	})
	return res, err
}

func checkRestoreIdentity(dir string, tc catalog.TunnelConfig) error {
	pin, err := streamtls.IdentityPin(streamtls.IdentityPath(dir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read listener identity: %w", err)
	}
	if err != nil || !streamtls.ValidPin(tc.StreamPin) || !strings.EqualFold(tc.StreamPin, pin) {
		return fmt.Errorf("listener identity does not match backup for %q; restore the original transport-identity.pem, or recreate this listener and pair its new setup link on the peer", tc.Name)
	}
	return nil
}

func lookupBackupTraffic(m map[string]TrafficEntry, origName, cleanName string) (TrafficEntry, bool) {
	if len(m) == 0 {
		return TrafficEntry{}, false
	}
	if v, ok := m[cleanName]; ok {
		return v, true
	}
	if origName != cleanName {
		if v, ok := m[origName]; ok {
			return v, true
		}
	}
	return TrafficEntry{}, false
}
