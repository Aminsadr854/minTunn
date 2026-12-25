package tunnel

import (
	"errors"
	"fmt"
	"math"

	"mintunn/pkg/catalog"
)

// BytesPerGB is 1 GiB (1024^3 bytes), matching panel and bot traffic formatting.
const BytesPerGB = uint64(1024 * 1024 * 1024)

// QuotaInfo describes a tunnel's live traffic usage against its configured quota.
type QuotaInfo struct {
	QuotaGB        float64 `json:"quota_gb"`
	LimitBytes     uint64  `json:"limit_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	RemainingBytes uint64  `json:"remaining_bytes"`
	Percent        float64 `json:"percent"`
	Active         bool    `json:"active"`
	Exhausted      bool    `json:"exhausted"`
	Stopped        bool    `json:"stopped"`
	Overridden     bool    `json:"overridden"`
}

// QuotaLimitBytes converts quotaGB to bytes (0 when unlimited).
func QuotaLimitBytes(quotaGB float64) uint64 {
	if quotaGB <= 0 || math.IsNaN(quotaGB) || math.IsInf(quotaGB, 0) {
		return 0
	}
	v := quotaGB * float64(BytesPerGB)
	if v >= float64(^uint64(0)) {
		return ^uint64(0)
	}
	return uint64(math.Round(v))
}

func saturatingAdd(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

// QuotaStatus returns the current usage and quota state for tc.
func QuotaStatus(tc catalog.TunnelConfig) QuotaInfo {
	rx, tx := TrafficTotal(tc.Name)
	used := saturatingAdd(rx, tx)
	limit := QuotaLimitBytes(tc.QuotaGB)
	q := QuotaInfo{
		QuotaGB:    tc.QuotaGB,
		LimitBytes: limit,
		UsedBytes:  used,
		Active:     limit > 0,
		Stopped:    tc.QuotaStopped,
		Overridden: tc.QuotaOverride,
	}
	if limit > 0 {
		if used >= limit {
			q.Exhausted = true
			q.RemainingBytes = 0
			q.Percent = 100
		} else {
			q.RemainingBytes = limit - used
			q.Percent = math.Round((float64(used)/float64(limit))*1000) / 10
		}
	}
	return q
}

// StartManual starts a tunnel explicitly on user command. If the tunnel has an
// exhausted quota (or was auto-stopped by quota), it enables QuotaOverride so
// the background agent will not automatically stop it again until reset or top-up.
func StartManual(st *catalog.Store, name string) (catalog.TunnelConfig, bool, error) {
	if st == nil || st.Dir == "" {
		return catalog.TunnelConfig{}, false, errors.New("invalid tunnel store")
	}
	var (
		tc       catalog.TunnelConfig
		overrode bool
	)
	err := catalog.WithStoreLock(st.Dir, func() error {
		if err := reloadStore(st); err != nil {
			return err
		}
		var ok bool
		tc, ok = st.Find(name)
		if !ok {
			return fmt.Errorf("tunnel %q not found", name)
		}
		unlock, err := lockConfigChange(st.Dir, tc.Name)
		if err != nil {
			return err
		}
		defer unlock()
		q := QuotaStatus(tc)
		if q.Active && (q.Exhausted || tc.QuotaStopped) {
			tc.QuotaOverride = true
			tc.QuotaStopped = false
			overrode = true
			if err := st.Upsert(tc); err != nil {
				overrode = false
				return err
			}
		}
		return Apply(tc)
	})
	return tc, overrode, err
}

// ResetQuotaUsage zeroes the tunnel's recorded traffic counter and clears any
// exhausted/override flags so normal quota enforcement resumes cleanly.
func ResetQuotaUsage(st *catalog.Store, name string) (catalog.TunnelConfig, error) {
	if st == nil || st.Dir == "" {
		return catalog.TunnelConfig{}, errors.New("invalid tunnel store")
	}
	var tc catalog.TunnelConfig
	err := catalog.WithStoreLock(st.Dir, func() error {
		if err := reloadStore(st); err != nil {
			return err
		}
		var ok bool
		tc, ok = st.Find(name)
		if !ok {
			return fmt.Errorf("tunnel %q not found", name)
		}
		unlock, err := lockConfigChange(st.Dir, tc.Name)
		if err != nil {
			return err
		}
		defer unlock()
		if err := ResetTraffic(tc.Name); err != nil {
			return err
		}
		tc.QuotaStopped = false
		tc.QuotaOverride = false
		return st.Upsert(tc)
	})
	return tc, err
}

// AddQuotaGB increases a tunnel's traffic quota by extraGB. If the tunnel was
// auto-stopped by quota and the new cap exceeds current usage, it clears
// QuotaStopped/QuotaOverride and restarts the tunnel automatically.
func AddQuotaGB(st *catalog.Store, name string, extraGB float64) (catalog.TunnelConfig, bool, error) {
	if st == nil || st.Dir == "" {
		return catalog.TunnelConfig{}, false, errors.New("invalid tunnel store")
	}
	if math.IsNaN(extraGB) || math.IsInf(extraGB, 0) || extraGB <= 0 || extraGB > maxQuotaGB {
		return catalog.TunnelConfig{}, false, fmt.Errorf("extra quota must be between 0 and %.0f GB", maxQuotaGB)
	}
	var (
		tc      catalog.TunnelConfig
		resumed bool
	)
	err := catalog.WithStoreLock(st.Dir, func() error {
		if err := reloadStore(st); err != nil {
			return err
		}
		var ok bool
		tc, ok = st.Find(name)
		if !ok {
			return fmt.Errorf("tunnel %q not found", name)
		}
		unlock, err := lockConfigChange(st.Dir, tc.Name)
		if err != nil {
			return err
		}
		defer unlock()
		next := math.Round((tc.QuotaGB+extraGB)*100) / 100
		if math.IsNaN(next) || math.IsInf(next, 0) || next > maxQuotaGB {
			return fmt.Errorf("total quota cannot exceed %.0f GB", maxQuotaGB)
		}
		if next <= tc.QuotaGB {
			return errors.New("extra quota increment is too small (minimum 0.01 GB)")
		}
		wasStopped := tc.QuotaStopped
		tc.QuotaGB = next
		q := QuotaStatus(tc)
		if !q.Exhausted {
			tc.QuotaStopped = false
			tc.QuotaOverride = false
		}
		if err := st.Upsert(tc); err != nil {
			return err
		}
		if wasStopped && !q.Exhausted {
			if err := Apply(tc); err != nil {
				return err
			}
			resumed = true
		}
		return nil
	})
	return tc, resumed, err
}

// EnforceQuota checks one tunnel against its configured traffic cap. When the
// cap is reached (and QuotaOverride is not set), it checkpoints traffic, stops
// the tunnel BEFORE persisting QuotaStopped=true, and reports tripped=true
// along with the final used and limit byte counts. If QuotaStopped is already
// true while the unit is still active, it stops the unit as well.
func EnforceQuota(st *catalog.Store, name string) (tripped bool, usedBytes, limitBytes uint64, err error) {
	if st == nil || st.Dir == "" {
		return false, 0, 0, errors.New("invalid tunnel store")
	}
	err = catalog.WithStoreLock(st.Dir, func() error {
		if err := reloadStore(st); err != nil {
			return err
		}
		tc, ok := st.Find(name)
		if !ok {
			return nil
		}
		if tc.QuotaGB <= 0 || tc.QuotaOverride {
			return nil
		}
		unlock, err := lockConfigChange(st.Dir, tc.Name)
		if err != nil {
			return err
		}
		defer unlock()
		if tc.QuotaStopped {
			if unitActive(Unit(tc)) || unitActive(otherUnit(tc)) {
				q := QuotaStatus(tc)
				usedBytes, limitBytes = q.UsedBytes, q.LimitBytes
				return Stop(tc)
			}
			return nil
		}
		_ = CheckpointTraffic(tc.Name)
		q := QuotaStatus(tc)
		usedBytes, limitBytes = q.UsedBytes, q.LimitBytes
		if !q.Active || !q.Exhausted {
			return nil
		}
		if err := Stop(tc); err != nil {
			return err
		}
		tc.QuotaStopped = true
		if err := st.Upsert(tc); err != nil {
			return err
		}
		tripped = true
		return nil
	})
	return tripped, usedBytes, limitBytes, err
}
