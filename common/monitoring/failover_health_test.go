package monitoring

import (
	"errors"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
)

func TestFailoverRequiresTwoLiveFailuresAndResetsOnSuccess(t *testing.T) {
	m, _ := newIPTestMonitor(t)
	assert := func(want FailoverHealth) {
		t.Helper()
		if got := m.FailoverStatus("node", "tcp"); got != want {
			t.Fatalf("health %v, want %v", got, want)
		}
	}
	assert(FailoverUnknown)
	result := testOutcome{outboundTag: "node", history: adapter.URLTestHistory{Time: time.Now(), Delay: 20}}
	m.applyResult(result)
	assert(FailoverHealthy)
	result.err = errors.New("timeout")
	result.history.Delay = TimeoutDelay
	m.applyResult(result)
	for range 10 {
		assert(FailoverUnknown)
		m.NotifyGroupHistory("node")
	}
	m.applyResult(result)
	assert(FailoverFailed)
	result.err = nil
	result.history.Delay = 30
	m.applyResult(result)
	assert(FailoverHealthy)
	m.outbounds["node"].from_cache = true
	assert(FailoverUnknown)
	m.outbounds["node"].from_cache = false
	result.err = errors.New("timeout")
	result.history.Delay = TimeoutDelay
	m.applyResult(result)
	assert(FailoverUnknown) // Successful result reset the consecutive count.
	if m.FailoverStatus("missing", "tcp") != FailoverUnknown {
		t.Fatal("missing node marked failed")
	}
}

type healthTestGroup struct {
	*ipTestOutbound
	selected string
	members  []string
}

func (g *healthTestGroup) Now() string   { return g.selected }
func (g *healthTestGroup) All() []string { return g.members }

func TestFailoverNestedHealthAndManualSelection(t *testing.T) {
	m, _ := newIPTestMonitor(t)
	m.outbounds["node"].failures = 2
	backup := &ipTestOutbound{Adapter: outbound.NewAdapter("test", "backup", []string{"tcp"}, nil)}
	m.outbounds["backup"] = &outboundState{outbound: backup, history: adapter.URLTestHistory{Time: time.Now(), Delay: 30}}
	group := &healthTestGroup{ipTestOutbound: &ipTestOutbound{Adapter: outbound.NewAdapter("balancer", "group", []string{"tcp", "udp"}, nil)}, selected: "node", members: []string{"node", "backup"}}
	m.outbounds["group"] = &outboundState{outbound: group}
	if m.FailoverStatus("group", "tcp") != FailoverHealthy {
		t.Fatal("healthy sibling did not protect group")
	}
	if m.FailoverStatus("group", "udp") != FailoverFailed {
		t.Fatal("TCP-only sibling counted as UDP backup")
	}
	manual := &healthTestGroup{ipTestOutbound: &ipTestOutbound{Adapter: outbound.NewAdapter("selector", "manual", []string{"tcp"}, nil)}, selected: "node", members: group.members}
	m.outbounds["manual"] = &outboundState{outbound: manual}
	if m.FailoverStatus("manual", "tcp") != FailoverFailed {
		t.Fatal("manual choice was overridden")
	}
	m.outbounds["backup"].from_cache = true
	if m.FailoverStatus("group", "tcp") != FailoverUnknown {
		t.Fatal("cached member must remain unverified")
	}
	m.outbounds["backup"].failures = 2
	if m.FailoverStatus("group", "tcp") != FailoverFailed {
		t.Fatal("all failed group remained usable")
	}
	group.members = []string{"group"}
	if m.FailoverStatus("group", "tcp") != FailoverUnknown {
		t.Fatal("cycle not bounded")
	}
}
