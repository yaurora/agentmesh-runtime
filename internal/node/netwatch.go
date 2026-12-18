package node

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/multiformats/go-multiaddr"
)

const (
	defaultNetWatchDebounce    = 750 * time.Millisecond
	defaultNetWatchMaxCoalesce = 2 * time.Second
)

// NetChangeSource emits a signal whenever OS network interfaces or routes change.
type NetChangeSource interface {
	Events(ctx context.Context) (<-chan struct{}, error)
}

// runNetChangeCoalescer debounces bursts of raw interface-change notifications.
// Each burst waits until debounce elapses quietly or maxCoalesce expires from
// the first event in the burst, whichever occurs first, then invokes onChange.
func runNetChangeCoalescer(
	ctx context.Context,
	events <-chan struct{},
	debounce, maxCoalesce time.Duration,
	onChange func(),
) {
	if debounce <= 0 {
		debounce = defaultNetWatchDebounce
	}
	if maxCoalesce <= 0 {
		maxCoalesce = defaultNetWatchMaxCoalesce
	}
	if maxCoalesce < debounce {
		maxCoalesce = debounce
	}

	var quietTimer, maxTimer *time.Timer
	var quietCh, maxCh <-chan time.Time
	pending := false

	stopTimers := func() {
		stopAndDrainTimer(quietTimer)
		stopAndDrainTimer(maxTimer)
		quietTimer = nil
		maxTimer = nil
		quietCh = nil
		maxCh = nil
		pending = false
	}
	defer stopTimers()

	flush := func() {
		stopTimers()
		if onChange != nil && ctx.Err() == nil {
			onChange()
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-events:
			if !ok {
				return
			}
			stopAndDrainTimer(quietTimer)
			quietTimer = time.NewTimer(debounce)
			quietCh = quietTimer.C
			if !pending {
				pending = true
				maxTimer = time.NewTimer(maxCoalesce)
				maxCh = maxTimer.C
			}
		case <-quietCh:
			flush()
		case <-maxCh:
			flush()
		}
	}
}

func stopAndDrainTimer(t *time.Timer) {
	if t == nil {
		return
	}
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

// extractIPFromMultiaddr returns the normalized direct IPv4/IPv6 address carried
// by addr, or ok=false if addr has no IP component.
func extractIPFromMultiaddr(addr multiaddr.Multiaddr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	for _, proto := range addr.Protocols() {
		if proto.Code != multiaddr.P_IP4 && proto.Code != multiaddr.P_IP6 {
			continue
		}
		val, err := addr.ValueForProtocol(proto.Code)
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(val)
		if err != nil {
			continue
		}
		return ip.Unmap(), true
	}
	return netip.Addr{}, false
}

func parseListenIP(addrStr string) (netip.Addr, bool) {
	ma, err := multiaddr.NewMultiaddr(strings.TrimSpace(addrStr))
	if err != nil {
		return netip.Addr{}, false
	}
	if hasCircuit(ma) {
		return netip.Addr{}, false
	}
	return extractIPFromMultiaddr(ma)
}

// checkStaticBindWarnings checks configured listen multiaddrs and local HTTP API
// bind address for concrete/non-loopback bindings that do not adapt to IP changes.
func checkStaticBindWarnings(listenAddrs []string, bindAddr string) []string {
	var warnings []string
	for _, addrStr := range listenAddrs {
		ip, ok := parseListenIP(addrStr)
		if !ok || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		wildcard := "/ip4/0.0.0.0/..."
		if ip.Is6() {
			wildcard = "/ip6/::/..."
		}
		warnings = append(warnings, fmt.Sprintf(
			"libp2p listener %q is bound to concrete IP %s; it will not bind new addresses if interfaces change (use wildcard %s for roaming)",
			addrStr, ip.String(), wildcard,
		))
	}
	trimmedBind := strings.TrimSpace(bindAddr)
	if trimmedBind != "" && !isLoopbackBindAddr(trimmedBind) {
		warnings = append(warnings, fmt.Sprintf(
			"gateway API --bind-addr %q is bound to a non-loopback address; prefer loopback 127.0.0.1:<port> or --bind-addr=\"\" (Unix socket) so network changes do not expose or break local API callers",
			trimmedBind,
		))
	}
	return warnings
}

// checkConcreteListenerDrift detects configured concrete non-loopback listeners
// whose bound IP is no longer present on any local OS interface.
func checkConcreteListenerDrift(listenAddrs []string, currentIPs map[netip.Addr]struct{}) []string {
	var warnings []string
	for _, addrStr := range listenAddrs {
		ip, ok := parseListenIP(addrStr)
		if !ok || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		if _, present := currentIPs[ip]; !present {
			warnings = append(warnings, fmt.Sprintf(
				"concrete libp2p listener %q references IP %s which is no longer assigned locally; node will not silently widen or rebind — restart with wildcard --listen if connectivity is impacted",
				addrStr, ip.String(),
			))
		}
	}
	return warnings
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// checkRoamingPrivateAnnounceNotice warns at startup when --reachability=private
// and --announce-private=true are paired with CGNAT, VPN, or multiple private IPs.
func checkRoamingPrivateAnnounceNotice(cfg Options, ifaceAddrs []multiaddr.Multiaddr) string {
	if cfg.EffectiveAnnouncePrivateMode() != AnnouncePrivateTrue {
		return ""
	}
	reachability := cfg.Reachability
	if reachability == "" {
		reachability = ReachabilityPrivate
	}
	if reachability != ReachabilityPrivate {
		return ""
	}
	privateV4 := make(map[netip.Addr]struct{})
	hasCGNAT := false
	hasVPN := false
	for _, a := range ifaceAddrs {
		ip, ok := extractIPFromMultiaddr(a)
		if !ok || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}
		if cgnatPrefix.Contains(ip) {
			hasCGNAT = true
		}
		if benchmarkPrefix.Contains(ip) {
			hasVPN = true
		}
		if ip.Is4() && ip.IsPrivate() {
			privateV4[ip] = struct{}{}
		}
	}
	if !hasCGNAT && !hasVPN && len(privateV4) < 2 {
		return ""
	}
	return fmt.Sprintf(
		"Node is using --reachability=private with --announce-private=true while multiple or virtual/CGNAT private interfaces are present (private_v4=%d, cgnat=%t, vpn_range=%t); consider --announce-private=auto or --announce-private=false so peers use relay circuits cleanly when roaming",
		len(privateV4), hasCGNAT, hasVPN,
	)
}
