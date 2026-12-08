package balancer

import (
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	N "github.com/sagernet/sing/common/network"
)

// Failover keeps the first supported member until it is confirmed unavailable.
// Recovery never preempts a working selection. A new instance starts from first.
type Failover struct {
	outbounds        map[string][]adapter.Outbound
	selectedOutbound map[string]adapter.Outbound
	health           func(string, string) monitoring.FailoverHealth
	mu               sync.Mutex
}

var _ Strategy = (*Failover)(nil)

func NewFailover(outbounds []adapter.Outbound, health func(string, string) monitoring.FailoverHealth) *Failover {
	byNetwork := convertOutbounds(outbounds)
	return &Failover{
		outbounds: byNetwork,
		health:    health,
		selectedOutbound: map[string]adapter.Outbound{
			N.NetworkTCP: byNetwork[N.NetworkTCP][0],
			N.NetworkUDP: byNetwork[N.NetworkUDP][0],
		},
	}
}

func (s *Failover) Now() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.selectedOutbound[N.NetworkTCP].Tag()
}

func (s *Failover) UpdateOutboundsInfo(_ map[string]*adapter.URLTestHistory) bool {
	// Query monitoring before taking the selection lock: nested group health
	// may inspect selectors, and must never hold our lock while doing so.
	changed := false
	for network, members := range s.outbounds {
		current := s.Select(adapter.InboundContext{}, network, false)
		if s.health(current.Tag(), network) != monitoring.FailoverFailed {
			continue
		}
		for _, member := range members {
			if s.health(member.Tag(), network) == monitoring.FailoverHealthy {
				updated := s.acceptRetry(network, current, member)
				changed = changed || updated
				break
			}
		}
	}
	return changed
}

func (s *Failover) Select(_ adapter.InboundContext, network string, _ bool) adapter.Outbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	if network != N.NetworkTCP && network != N.NetworkUDP {
		network = N.NetworkTCP
	}
	return s.selectedOutbound[network]
}

func (s *Failover) acceptRetry(network string, failed, next adapter.Outbound) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.selectedOutbound[network] != failed || failed.Tag() == next.Tag() {
		return false // Another request/monitor update already selected a replacement.
	}
	s.selectedOutbound[network] = next
	return true
}
