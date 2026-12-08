package balancer

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
)

type dialRetryKey struct{}

type dialRetryBudget struct {
	remaining atomic.Int32
	failed    sync.Map
	ordered   bool
}

// Ordinary balancing retains one retry. Failover shares at most eight retries
// across the entire nested tree, allowing a child to exhaust its backups before
// its parent changes regions without unbounded attempts or repeated failures.
func withDialRetryBudget(ctx context.Context, failover ...bool) context.Context {
	if ctx.Value(dialRetryKey{}) != nil {
		return ctx
	}
	budget := new(dialRetryBudget)
	budget.remaining.Store(1)
	if len(failover) > 0 && failover[0] {
		budget.remaining.Store(8)
		budget.ordered = true
	}
	return context.WithValue(ctx, dialRetryKey{}, budget)
}

func (s *Balancer) retryOutbound(ctx context.Context, failed adapter.Outbound, network string) adapter.Outbound {
	budget, _ := ctx.Value(dialRetryKey{}).(*dialRetryBudget)
	if budget != nil {
		budget.failed.Store(failed.Tag(), true)
	}
	if ctx.Err() != nil || budget == nil || budget.remaining.Load() <= 0 ||
		(s.options.Strategy != StrategyLowestDelay && s.options.Strategy != StrategyFailover && !budget.ordered) {
		return nil
	}
	failedLeaf, _ := s.monitor.HealthyOutboundHistory(failed.Tag())
	var best adapter.Outbound
	bestDelay := monitoring.TimeoutDelay
	for _, tag := range s.tags {
		if _, tried := budget.failed.Load(tag); tried {
			continue
		}
		candidate, ok := s.outbound.Outbound(tag)
		if !ok || !slices.Contains(candidate.Network(), network) {
			continue
		}
		leaf, h := s.monitor.HealthyOutboundHistory(tag)
		if s.options.Strategy == StrategyFailover {
			if s.monitor.FailoverStatus(tag, network) == monitoring.FailoverHealthy {
				best = candidate
				break
			}
			continue
		}
		if _, tried := budget.failed.Load(leaf); tried && leaf != "" {
			continue
		}
		if failedLeaf != "" && leaf == failedLeaf {
			continue
		}
		if h == nil || h.IsFromCache || h.Delay == 0 || h.Delay >= bestDelay {
			continue
		}
		best, bestDelay = candidate, h.Delay
	}
	if best != nil && budget.remaining.Add(-1) >= 0 {
		return best
	}
	return nil
}

func (s *Balancer) acceptRetry(network string, failed, next adapter.Outbound) {
	if strategy, ok := s.strategyFn.(*Failover); ok && strategy.acceptRetry(network, failed, next) {
		s.interruptGroup.Interrupt(s.interruptExternalConnections)
		s.monitor.NotifyGroupHistory(s.Tag())
	}
}
