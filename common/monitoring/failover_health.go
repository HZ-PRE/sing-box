package monitoring

import (
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
)

type FailoverHealth uint8

const (
	FailoverUnknown FailoverHealth = iota
	FailoverHealthy
	FailoverFailed
)

// FailoverStatus separates unverified startup/cache data from confirmed failure.
// Automatic groups remain usable while any supported member can recover them;
// a manual selector can only use its selected member.
func (m *OutboundMonitoring) FailoverStatus(tag, network string) FailoverHealth {
	return m.failoverStatus(tag, network, 0)
}

func (m *OutboundMonitoring) failoverStatus(tag, network string, depth int) FailoverHealth {
	state := m.outbounds[tag]
	if state == nil || depth >= 32 {
		return FailoverUnknown
	}
	if !slices.Contains(state.outbound.Network(), network) {
		return FailoverFailed
	}
	if group, ok := state.outbound.(adapter.OutboundGroup); ok {
		members := group.All()
		if state.outbound.Type() != C.TypeBalancer && state.outbound.Type() != C.TypeURLTest {
			members = []string{group.Now()}
		}
		result := FailoverFailed
		for _, member := range members {
			switch m.failoverStatus(member, network, depth+1) {
			case FailoverHealthy:
				return FailoverHealthy
			case FailoverUnknown:
				result = FailoverUnknown
			}
		}
		return result
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.failures >= 2 {
		return FailoverFailed
	}
	if state.invalid || state.from_cache || state.history.Delay == 0 || state.history.Delay >= TimeoutDelay ||
		state.history.Time.IsZero() || time.Since(state.history.Time) > m.mainInterval+m.urlTestTimeout {
		return FailoverUnknown
	}
	return FailoverHealthy
}
