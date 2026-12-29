package main

import "time"

// Counters are unsigned DWORDs. Differences also work across a 32-bit wrap.
type adapterSample struct {
	index, changed, rx, tx uint32
	at                     time.Time
}

func (s adapterSample) rates(prev adapterSample) []uint64 {
	dt := s.at.Sub(prev.at)
	if dt < time.Second || dt > 20*time.Second || s.index == 0 || s.index != prev.index || s.changed != prev.changed {
		return nil
	}
	return []uint64{uint64(float64(s.rx-prev.rx) / dt.Seconds()), uint64(float64(s.tx-prev.tx) / dt.Seconds())}
}
