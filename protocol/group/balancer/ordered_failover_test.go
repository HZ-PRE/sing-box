package balancer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func TestOrderedFailoverStartupOrderRecoveryAndRestart(t *testing.T) {
	var nodes []adapter.Outbound
	for _, tag := range []string{"hk", "sg", "jp"} {
		nodes = append(nodes, &testNode{Adapter: outbound.NewAdapter("test", tag, []string{N.NetworkTCP, N.NetworkUDP}, nil)})
	}
	health := map[string]monitoring.FailoverHealth{"sg": monitoring.FailoverHealthy, "jp": monitoring.FailoverHealthy}
	status := func(tag, network string) monitoring.FailoverHealth { return health[tag] }
	s := NewFailover(nodes, status)
	assertSelected := func(want string) {
		t.Helper()
		s.UpdateOutboundsInfo(nil)
		if s.Now() != want {
			t.Fatalf("selected %s, want %s", s.Now(), want)
		}
	}
	assertSelected("hk") // Other probes finish first; unknown first member stays.
	health["hk"] = monitoring.FailoverHealthy
	assertSelected("hk")
	health["hk"] = monitoring.FailoverFailed
	assertSelected("sg") // Ordered, not fastest/last member.
	health["hk"] = monitoring.FailoverHealthy
	assertSelected("sg") // No failback.
	health["sg"] = monitoring.FailoverFailed
	assertSelected("hk") // Rescan configured order on the next failure.
	for tag := range health {
		health[tag] = monitoring.FailoverFailed
	}
	assertSelected("hk") // All failed: no oscillation or nil selection.
	health["jp"] = monitoring.FailoverHealthy
	assertSelected("jp")
	s = NewFailover(nodes, status)
	if s.Now() != "hk" {
		t.Fatal("restart retained previous selection")
	}
}

func TestOrderedFailoverNetworkSelectionAndConcurrentReads(t *testing.T) {
	a := &testNode{Adapter: outbound.NewAdapter("test", "tcp", []string{N.NetworkTCP}, nil)}
	b := &testNode{Adapter: outbound.NewAdapter("test", "both", []string{N.NetworkTCP, N.NetworkUDP}, nil)}
	s := NewFailover([]adapter.Outbound{a, b}, func(string, string) monitoring.FailoverHealth { return monitoring.FailoverHealthy })
	if s.Select(adapter.InboundContext{}, N.NetworkUDP, true) != b || s.Now() != "tcp" {
		t.Fatal("network support ignored")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				s.UpdateOutboundsInfo(nil)
				s.Now()
				s.Select(adapter.InboundContext{}, N.NetworkUDP, true)
			}
		}()
	}
	wg.Wait()
}

func TestOrderedFailoverKeepsGroupWhileChildRecovers(t *testing.T) {
	ctx, _, nodes, child, parent := newStrategyFixture(t, StrategyFailover)
	eventually(t, func() bool { return child.Now() == "fast" && parent.Now() == "region" })
	nodes[1].failed.Store(true)
	conn, err := parent.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	eventually(t, func() bool { return child.Now() == "slow" })
	if parent.Now() != "region" || nodes[2].businessDials.Load() != 0 {
		t.Fatal("abandoned a group with a healthy backup")
	}
}

func TestOrderedFailoverNestedDialFailureAndNoFailback(t *testing.T) {
	ctx, m, nodes, child, parent := newStrategyFixture(t, StrategyFailover)
	eventually(t, func() bool { return child.Now() == "fast" && parent.Now() == "region" })
	nodes[0].failed.Store(true)
	nodes[1].failed.Store(true)
	conn, err := parent.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
	if err != nil {
		t.Fatalf("nested retry did not reach second group: %v", err)
	}
	conn.Close()
	eventually(t, func() bool { return parent.Now() == "middle" })
	if nodes[2].businessDials.Load() != 1 {
		t.Fatal("backup not used")
	}
	nodes[0].failed.Store(false)
	nodes[1].failed.Store(false)
	m.TestNow("region")
	eventually(t, func() bool { return m.FailoverStatus("region", N.NetworkTCP) == monitoring.FailoverHealthy })
	parent.updateOutbounds()
	if parent.Now() != "middle" {
		t.Fatal("recovered first group preempted working backup")
	}
}

func TestOrderedFailoverPeriodicFailure(t *testing.T) {
	_, m, nodes, _, parent := newStrategyFixture(t, StrategyFailover, 100*time.Millisecond)
	nodes[0].failed.Store(true)
	nodes[1].failed.Store(true)
	eventually(t, func() bool {
		return m.FailoverStatus("region", N.NetworkTCP) == monitoring.FailoverFailed && parent.Now() == "middle"
	})
}

func TestOrderedFailoverUDPAndCancellation(t *testing.T) {
	ctx, _, nodes, _, parent := newStrategyFixture(t, StrategyFailover)
	nodes[2].packetHealthy.Store(true)
	conn, err := parent.ListenPacket(ctx, M.ParseSocksaddr("127.0.0.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if parent.strategyFn.Select(adapter.InboundContext{}, N.NetworkUDP, true).Tag() != "middle" {
		t.Fatal("UDP backup not retained")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	before := nodes[0].businessDials.Load() + nodes[1].businessDials.Load() + nodes[2].businessDials.Load()
	_, _ = parent.DialContext(cancelled, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
	after := nodes[0].businessDials.Load() + nodes[1].businessDials.Load() + nodes[2].businessDials.Load()
	if after-before > 1 {
		t.Fatal("cancelled request retried")
	}
}

func TestOrderedFailoverRetryBudgetIsSharedAndBounded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager := &testOutbounds{}
	ctx = service.ContextWith[adapter.OutboundManager](ctx, manager)
	ctx = service.ContextWith[adapter.EndpointManager](ctx, &testEndpoints{})
	logger := log.NewNOPFactory().Logger()
	m, err := monitoring.NewOutboundMonitoring(ctx, logger, option.MonitoringOptions{
		URLs: []string{server.URL}, Interval: badoption.Duration(time.Hour),
		URLTestTimeout: badoption.Duration(time.Second), DebounceWindow: badoption.Duration(time.Millisecond),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx = service.ContextWithPtr(ctx, m)
	var tags []string
	var nodes []*testNode
	for i := range 12 {
		tag := strconv.Itoa(i)
		node := &testNode{Adapter: outbound.NewAdapter("test", tag, []string{N.NetworkTCP, N.NetworkUDP}, nil), address: server.Listener.Addr().String()}
		node.delay.Store(2)
		nodes = append(nodes, node)
		tags = append(tags, tag)
		manager.items = append(manager.items, node)
	}
	childOut, err := NewLoadBalance(ctx, nil, logger, "child", option.BalancerOutboundOptions{Strategy: StrategyLowestDelay, Outbounds: tags[:6]})
	if err != nil {
		t.Fatal(err)
	}
	parentOut, err := NewLoadBalance(ctx, nil, logger, "parent", option.BalancerOutboundOptions{Strategy: StrategyFailover, Outbounds: append([]string{"child"}, tags[6:]...)})
	if err != nil {
		t.Fatal(err)
	}
	child, parent := childOut.(*Balancer), parentOut.(*Balancer)
	manager.items = append(manager.items, child, parent)
	defer child.Close()
	defer parent.Close()
	if err := m.Start(adapter.StartStateInitialize); err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(adapter.StartStatePostStart); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool {
		for _, tag := range tags {
			if m.FailoverStatus(tag, N.NetworkTCP) != monitoring.FailoverHealthy {
				return false
			}
		}
		return true
	})
	for _, node := range nodes {
		node.failed.Store(true)
	}
	conn, err := parent.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
	if conn != nil {
		conn.Close()
	}
	if err == nil {
		t.Fatal("offline tree connected")
	}
	var attempts int32
	for _, node := range nodes {
		count := node.businessDials.Load()
		if count > 1 {
			t.Fatalf("repeated dial to %s", node.Tag())
		}
		attempts += count
	}
	if attempts != 9 {
		t.Fatalf("nested tree must share eight retries, got %d actual dials", attempts)
	}
}

func TestOrderedFailoverAllNodesFailWithoutRepeatedDials(t *testing.T) {
	ctx, _, nodes, _, parent := newStrategyFixture(t, StrategyFailover)
	for _, node := range nodes {
		node.failed.Store(true)
	}
	conn, err := parent.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
	if conn != nil {
		conn.Close()
	}
	if err == nil {
		t.Fatal("offline tree connected")
	}
	for _, node := range nodes {
		if count := node.businessDials.Load(); count > 1 {
			t.Fatalf("%s dialed %d times", node.Tag(), count)
		}
	}
}
