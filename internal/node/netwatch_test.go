package node

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/multiformats/go-multiaddr"
)

type fakeNetChangeSource struct {
	ch chan struct{}
}

func newFakeNetChangeSource() *fakeNetChangeSource {
	return &fakeNetChangeSource{ch: make(chan struct{}, 8)}
}

func (f *fakeNetChangeSource) Events(ctx context.Context) (<-chan struct{}, error) {
	out := make(chan struct{}, 8)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-f.ch:
				if !ok {
					return
				}
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	return out, nil
}

func startBareNodeWithOptions(t *testing.T, ctx context.Context, mutate func(*Options)) (*AgentMeshNode, func()) {
	t.Helper()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	priv, _, err := crypto.GenerateKeyPair(crypto.Ed25519, -1)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	opts := Options{
		PrivKey:           priv,
		Store:             store,
		DiscoveryInterval: "1s",
		ListenAddrs:       []string{"/ip4/0.0.0.0/tcp/0"},
		NodeConfig:        &NodeConfigComplete{},
		KeyGracePeriod:    24 * time.Hour,
		MonitorBootstrap:  2 * time.Minute,
		MonitorInterval:   1 * time.Minute,
	}
	if mutate != nil {
		mutate(&opts)
	}
	n, err := NewAgentMeshNode(opts)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	n.BiscuitTimeout = 500 * time.Millisecond
	if err := n.Start(ctx); err != nil {
		_ = n.Teardown()
		_ = store.Close()
		t.Fatal(err)
	}
	cleanup := func() {
		_ = n.Teardown()
		_ = store.Close()
	}
	return n, cleanup
}

func containsMultiaddrPrefix(addrs []multiaddr.Multiaddr, prefix string) bool {
	for _, a := range addrs {
		if strings.HasPrefix(a.String(), prefix) {
			return true
		}
	}
	return false
}

func containsStringPrefix(vals []string, prefix string) bool {
	for _, v := range vals {
		if strings.HasPrefix(v, prefix) {
			return true
		}
	}
	return false
}

func TestNetWatchDebounceAndSignalAddressChange(t *testing.T) {
	t.Run("coalescer debounces bursts and honors maxCoalesce", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		raw := make(chan struct{}, 16)
		var calls atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			runNetChangeCoalescer(ctx, raw, 45*time.Millisecond, 140*time.Millisecond, func() {
				calls.Add(1)
			})
		}()

		for range 5 {
			raw <- struct{}{}
			time.Sleep(10 * time.Millisecond)
		}
		deadline := time.Now().Add(time.Second)
		for calls.Load() < 1 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("burst calls = %d, want 1", got)
		}

		// Continuous events faster than debounce should still flush by maxCoalesce.
		stopFeed := make(chan struct{})
		go func() {
			tick := time.NewTicker(20 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stopFeed:
					return
				case <-tick.C:
					select {
					case raw <- struct{}{}:
					default:
					}
				}
			}
		}()
		time.Sleep(200 * time.Millisecond)
		close(stopFeed)
		if got := calls.Load(); got < 2 {
			t.Fatalf("expected maxCoalesce flush during steady events, calls = %d", got)
		}
		cancel()
		<-done
	})

	t.Run("node coalesces burst and immediately updates Host.Addrs and reprovide trigger", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		var ifMu sync.Mutex
		currentIfaces := []multiaddr.Multiaddr{multiaddr.StringCast("/ip4/198.51.100.10")}
		src := newFakeNetChangeSource()

		n, cleanup := startBareNodeWithOptions(t, ctx, func(opts *Options) {
			opts.NetChangeSource = src
			opts.NetWatchDebounce = 30 * time.Millisecond
			opts.NetWatchMaxCoalesce = 120 * time.Millisecond
			opts.InterfaceAddrsFn = func() ([]multiaddr.Multiaddr, error) {
				ifMu.Lock()
				defer ifMu.Unlock()
				out := make([]multiaddr.Multiaddr, len(currentIfaces))
				copy(out, currentIfaces)
				return out, nil
			}
		})
		defer cleanup()

		// Swap local interface IP from TEST-NET-2 to TEST-NET-3 and inject burst.
		ifMu.Lock()
		currentIfaces = []multiaddr.Multiaddr{multiaddr.StringCast("/ip4/203.0.113.42")}
		ifMu.Unlock()

		for range 3 {
			src.ch <- struct{}{}
			time.Sleep(8 * time.Millisecond)
		}

		deadline := time.Now().Add(2 * time.Second)
		for n.addressChangeRefreshes.Load() < 1 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if got := n.addressChangeRefreshes.Load(); got != 1 {
			t.Fatalf("addressChangeRefreshes = %d, want 1 after burst", got)
		}

		addrs := n.Host.Addrs()
		if !containsMultiaddrPrefix(addrs, "/ip4/203.0.113.42/") {
			t.Fatalf("Host.Addrs() = %v, want new interface /ip4/203.0.113.42/", addrs)
		}
		if containsMultiaddrPrefix(addrs, "/ip4/198.51.100.10/") {
			t.Fatalf("Host.Addrs() = %v, stale IP /ip4/198.51.100.10/ still present", addrs)
		}

		// Unit verification of direct handleNetChange signaling reprovide + monitor triggers.
		synthetic := &AgentMeshNode{
			config: Options{
				ListenAddrs: []string{"/ip4/0.0.0.0/tcp/5002"},
				InterfaceAddrsFn: func() ([]multiaddr.Multiaddr, error) {
					return []multiaddr.Multiaddr{multiaddr.StringCast("/ip4/203.0.113.99")}, nil
				},
			},
			reprovideTrigger: make(chan struct{}, 1),
			monitorTrigger:   make(chan struct{}, 1),
		}
		synthetic.handleNetChange()
		select {
		case <-synthetic.reprovideTrigger:
		default:
			t.Fatal("expected handleNetChange to signal reprovideTrigger")
		}
		select {
		case <-synthetic.monitorTrigger:
		default:
			t.Fatal("expected handleNetChange to signal monitorTrigger")
		}
	})

	t.Run("OS NetChangeSource starts and closes cleanly on context cancel", func(t *testing.T) {
		osCtx, osCancel := context.WithCancel(context.Background())
		ch, err := newOSNetChangeSource().Events(osCtx)
		if err != nil {
			t.Skipf("OS netchange watcher unavailable in environment: %v", err)
		}
		osCancel()
		select {
		case _, ok := <-ch:
			if ok {
				// drain until closed
				for range ch {
				}
			}
		case <-time.After(2 * time.Second):
			t.Fatal("OS NetChangeSource did not close channel promptly after context cancellation")
		}
	})
}

func TestNetWatchWakesRouterMonitorEarly(t *testing.T) {
	t.Run("trigger wakes monitor before bootstrap and check interval", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mgr := &fakeAttacher{attached: 0, want: 1, topUps: []int{0, 1}}
		authReady := make(chan struct{})
		close(authReady)
		trigger := make(chan struct{}, 1)

		reconnectedCh := make(chan struct{}, 1)
		fatalCalls := atomic.Int32{}
		done := make(chan struct{})

		go func() {
			defer close(done)
			runConnectionMonitor(
				ctx,
				mgr,
				5*time.Second,
				time.Hour,
				3,
				authReady,
				trigger,
				nil,
				func(context.Context) {
					select {
					case reconnectedCh <- struct{}{}:
					default:
					}
				},
				func(int, int) {
					fatalCalls.Add(1)
				},
			)
		}()

		time.Sleep(15 * time.Millisecond)
		trigger <- struct{}{}

		select {
		case <-reconnectedCh:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("timed out waiting for trigger to wake connection monitor and reconnect")
		}
		if fatalCalls.Load() != 0 {
			t.Fatalf("unexpected fatal call: %d", fatalCalls.Load())
		}
		cancel()
		<-done
	})

	t.Run("triggered disconnect does not consume periodic fatal failure budget", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mgr := &fakeAttacher{attached: 0, want: 1}
		authReady := make(chan struct{})
		close(authReady)
		trigger := make(chan struct{}, 1)
		sweeps := atomic.Int32{}
		fatalCalls := atomic.Int32{}
		done := make(chan struct{})

		go func() {
			defer close(done)
			runConnectionMonitor(
				ctx,
				mgr,
				0,
				time.Hour,
				2,
				authReady,
				trigger,
				func(time.Time) { sweeps.Add(1) },
				nil,
				func(int, int) { fatalCalls.Add(1) },
			)
		}()

		for range 5 {
			trigger <- struct{}{}
			deadline := time.Now().Add(200 * time.Millisecond)
			prev := sweeps.Load()
			for sweeps.Load() == prev && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
		}
		if fatalCalls.Load() != 0 {
			t.Fatalf("fatalCalls = %d, want 0 during trigger-only checks", fatalCalls.Load())
		}
		cancel()
		<-done
	})
}

func TestDebugNetworkInfoUpdatesAfterAddressChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var ifMu sync.Mutex
	currentIfaces := []multiaddr.Multiaddr{multiaddr.StringCast("/ip4/198.51.100.10")}
	src := newFakeNetChangeSource()

	n, cleanup := startBareNodeWithOptions(t, ctx, func(opts *Options) {
		opts.NetChangeSource = src
		opts.NetWatchDebounce = 25 * time.Millisecond
		opts.NetWatchMaxCoalesce = 80 * time.Millisecond
		opts.InterfaceAddrsFn = func() ([]multiaddr.Multiaddr, error) {
			ifMu.Lock()
			defer ifMu.Unlock()
			out := make([]multiaddr.Multiaddr, len(currentIfaces))
			copy(out, currentIfaces)
			return out, nil
		}
	})
	defer cleanup()

	handler := newDebugHandler(n)
	fetch := func() (map[string]any, networkInfoResponse) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/debug/network-info", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /debug/network-info status = %d, want 200 (%s)", rec.Code, rec.Body.String())
		}
		var rawMap map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
			t.Fatalf("decode raw map: %v", err)
		}
		var typed networkInfoResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &typed); err != nil {
			t.Fatalf("decode typed networkInfoResponse: %v", err)
		}
		return rawMap, typed
	}

	rawBefore, before := fetch()
	if before.AddressChangeRefreshes != 0 {
		t.Fatalf("initial AddressChangeRefreshes = %d, want 0", before.AddressChangeRefreshes)
	}
	if before.LastAddressChangeAt != "" {
		t.Fatalf("initial LastAddressChangeAt = %q, want empty", before.LastAddressChangeAt)
	}
	for _, key := range []string{"listen_addresses", "announced_addresses", "directory_addresses"} {
		if _, ok := rawBefore[key].([]any); !ok {
			t.Fatalf("expected %s to serialize as JSON array, got %#v", key, rawBefore[key])
		}
	}

	ifMu.Lock()
	currentIfaces = []multiaddr.Multiaddr{multiaddr.StringCast("/ip4/203.0.113.55")}
	ifMu.Unlock()
	src.ch <- struct{}{}

	var after networkInfoResponse
	var rawAfter map[string]any
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rawAfter, after = fetch()
		if after.AddressChangeRefreshes >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if after.AddressChangeRefreshes != 1 {
		t.Fatalf("AddressChangeRefreshes = %d, want 1", after.AddressChangeRefreshes)
	}
	if _, err := time.Parse(time.RFC3339Nano, after.LastAddressChangeAt); err != nil {
		t.Fatalf("LastAddressChangeAt %q is not valid RFC3339Nano: %v", after.LastAddressChangeAt, err)
	}
	if !containsStringPrefix(after.AnnouncedAddresses, "/ip4/203.0.113.55/") {
		t.Fatalf("AnnouncedAddresses = %v, want /ip4/203.0.113.55/", after.AnnouncedAddresses)
	}
	if containsStringPrefix(after.AnnouncedAddresses, "/ip4/198.51.100.10/") {
		t.Fatalf("AnnouncedAddresses = %v, stale /ip4/198.51.100.10/ still present", after.AnnouncedAddresses)
	}
	for _, key := range []string{"listen_addresses", "announced_addresses", "directory_addresses"} {
		if _, ok := rawAfter[key].([]any); !ok {
			t.Fatalf("expected post-change %s to serialize as JSON array, got %#v", key, rawAfter[key])
		}
	}
}

func TestConcreteListenAndNonLoopbackBindWarnings(t *testing.T) {
	t.Run("wildcard listen and loopback or empty bind-addr produce zero warnings", func(t *testing.T) {
		for _, bindAddr := range []string{"", "127.0.0.1:8080", "localhost:8080", "[::1]:8080"} {
			if got := checkStaticBindWarnings([]string{"/ip4/0.0.0.0/udp/5001/quic-v1", "/ip4/0.0.0.0/tcp/5002", "/ip4/127.0.0.1/tcp/5003"}, bindAddr); len(got) != 0 {
				t.Fatalf("bindAddr=%q: unexpected warnings %v", bindAddr, got)
			}
		}
	})

	t.Run("concrete listen and non-loopback bind-addr emit actionable warnings", func(t *testing.T) {
		got := checkStaticBindWarnings(
			[]string{"/ip4/198.51.100.10/tcp/5002", "/ip6/2001:db8::10/tcp/5002"},
			"0.0.0.0:8080",
		)
		if len(got) != 3 {
			t.Fatalf("got %d warnings %v, want 3", len(got), got)
		}
		if !strings.Contains(got[0], "198.51.100.10") || !strings.Contains(got[0], "/ip4/0.0.0.0/...") {
			t.Fatalf("unexpected IPv4 concrete listen warning: %q", got[0])
		}
		if !strings.Contains(got[1], "2001:db8::10") || !strings.Contains(got[1], "/ip6/::/...") {
			t.Fatalf("unexpected IPv6 concrete listen warning: %q", got[1])
		}
		if !strings.Contains(got[2], "0.0.0.0:8080") || !strings.Contains(got[2], "non-loopback") {
			t.Fatalf("unexpected bind-addr warning: %q", got[2])
		}
	})

	t.Run("concrete listener drift warns without mutating config.ListenAddrs", func(t *testing.T) {
		listen := []string{"/ip4/198.51.100.10/tcp/5002", "/ip4/0.0.0.0/udp/5001/quic-v1"}
		currentIPs := map[netip.Addr]struct{}{
			netip.MustParseAddr("203.0.113.42"): {},
		}
		drift := checkConcreteListenerDrift(listen, currentIPs)
		if len(drift) != 1 || !strings.Contains(drift[0], "198.51.100.10") || !strings.Contains(drift[0], "will not silently widen") {
			t.Fatalf("unexpected drift warnings: %v", drift)
		}

		// Present IP produces no drift warning.
		currentIPs[netip.MustParseAddr("198.51.100.10")] = struct{}{}
		if got := checkConcreteListenerDrift(listen, currentIPs); len(got) != 0 {
			t.Fatalf("expected no drift when concrete IP is present, got %v", got)
		}

		// handleNetChange preserves explicit ListenAddrs and does not rebind to wildcard.
		n := &AgentMeshNode{
			config: Options{
				ListenAddrs: slices.Clone(listen),
				InterfaceAddrsFn: func() ([]multiaddr.Multiaddr, error) {
					return []multiaddr.Multiaddr{multiaddr.StringCast("/ip4/203.0.113.42")}, nil
				},
			},
			reprovideTrigger: make(chan struct{}, 1),
			monitorTrigger:   make(chan struct{}, 1),
		}
		n.handleNetChange()
		if !slices.Equal(n.config.ListenAddrs, listen) {
			t.Fatalf("config.ListenAddrs mutated to %v, want %v", n.config.ListenAddrs, listen)
		}
	})
}
