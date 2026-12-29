// Package netinfo discovers local LAN addresses and manages TCP listener binding.
package netinfo

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

var (
	// ErrNoLANIP indicates no usable non-loopback IPv4 interface was found.
	ErrNoLANIP = errors.New("no usable LAN IPv4 address found")
	// ErrInvalidHost indicates an explicitly supplied host override is malformed.
	ErrInvalidHost = errors.New("invalid host value")
	// ErrInterfaceNotFound indicates a requested network interface does not exist or has no usable IPv4 address.
	ErrInterfaceNotFound = errors.New("network interface not found or has no usable IPv4 address")
)

// Options controls host resolution.
type Options struct {
	Host          string
	InterfaceName string
}

// Candidate represents a network interface IPv4 address eligible for LAN serving.
type Candidate struct {
	InterfaceName string
	Flags         net.Flags
	IP            netip.Addr
}

// ResolveHost returns the host/IP string to advertise in LAN URLs and QR codes.
// When opts.Host is set, it validates and returns it verbatim. Otherwise it
// auto-detects the best active LAN IPv4 address (optionally filtered by opts.InterfaceName).
func ResolveHost(opts Options) (string, error) {
	if host := strings.TrimSpace(opts.Host); host != "" {
		if err := validateHost(host); err != nil {
			return "", err
		}
		return host, nil
	}

	addr, err := DetectLANIP(strings.TrimSpace(opts.InterfaceName))
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

// DetectLANIP inspects local network interfaces and selects the highest-scoring
// usable LAN IPv4 address. If ifaceName is non-empty, only that interface is considered.
func DetectLANIP(ifaceName string) (netip.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("list network interfaces: %w", err)
	}

	candidates := make([]Candidate, 0, len(ifaces))
	for _, iface := range ifaces {
		if ifaceName != "" && iface.Name != ifaceName {
			continue
		}
		addrs, addrErr := iface.Addrs()
		if addrErr != nil {
			continue
		}
		for _, raw := range addrs {
			ip, ok := extractIPv4(raw)
			if !ok {
				continue
			}
			candidates = append(candidates, Candidate{
				InterfaceName: iface.Name,
				Flags:         iface.Flags,
				IP:            ip,
			})
		}
	}

	addr, err := SelectBestIP(candidates)
	if err != nil {
		if ifaceName != "" {
			return netip.Addr{}, fmt.Errorf("%w: %s", ErrInterfaceNotFound, ifaceName)
		}
		return netip.Addr{}, err
	}
	return addr, nil
}

// SelectBestIP picks the best LAN IPv4 address from a list of candidates.
// Separated from OS interface enumeration so scoring is deterministically testable.
func SelectBestIP(candidates []Candidate) (netip.Addr, error) {
	type scored struct {
		candidate Candidate
		score     int
	}

	eligible := make([]scored, 0, len(candidates))
	for _, c := range candidates {
		if !isUsableCandidate(c) {
			continue
		}
		eligible = append(eligible, scored{
			candidate: c,
			score:     ScoreCandidate(c),
		})
	}

	if len(eligible) == 0 {
		return netip.Addr{}, ErrNoLANIP
	}

	slices.SortFunc(eligible, func(a, b scored) int {
		if a.score != b.score {
			return b.score - a.score // higher score first
		}
		if cmp := strings.Compare(a.candidate.InterfaceName, b.candidate.InterfaceName); cmp != 0 {
			return cmp
		}
		return a.candidate.IP.Compare(b.candidate.IP)
	})

	return eligible[0].candidate.IP, nil
}

// ScoreCandidate computes a heuristic priority score for a usable LAN candidate.
// Higher scores represent preferred physical Wi-Fi/Ethernet LAN interfaces.
func ScoreCandidate(c Candidate) int {
	score := 0

	switch {
	case prefix192168.Contains(c.IP):
		score += 40
	case prefix10.Contains(c.IP):
		score += 35
	case prefix17216.Contains(c.IP):
		score += 30
	case prefixCGNAT.Contains(c.IP):
		// Carrier-grade NAT (100.64.0.0/10) is commonly used by Tailscale/VPN meshes.
		score -= 30
	default:
		score += 10
	}

	if c.Flags&net.FlagBroadcast != 0 {
		score += 20
	}
	if c.Flags&net.FlagPointToPoint != 0 {
		score -= 40
	}

	name := strings.ToLower(c.InterfaceName)
	switch {
	case hasAnyPrefix(name, virtualPrefixes):
		score -= 60
	case hasAnyPrefix(name, preferredPrefixes):
		score += 25
		if name == "en0" {
			score += 5
		}
	}

	return score
}

var (
	prefix192168 = netip.MustParsePrefix("192.168.0.0/16")
	prefix10     = netip.MustParsePrefix("10.0.0.0/8")
	prefix17216  = netip.MustParsePrefix("172.16.0.0/12")
	prefixCGNAT  = netip.MustParsePrefix("100.64.0.0/10")

	preferredPrefixes = []string{"en", "eth", "wlan", "wl", "wifi", "wi-fi"}
	virtualPrefixes   = []string{
		"docker", "br-", "veth", "virbr", "vmnet", "vboxnet",
		"utun", "tun", "tap", "wg", "tailscale", "zt",
		"awdl", "llw", "anpi", "bridge", "lo",
	}
)

func isUsableCandidate(c Candidate) bool {
	if !c.IP.IsValid() || !c.IP.Is4() {
		return false
	}
	if c.Flags&net.FlagUp == 0 || c.Flags&net.FlagLoopback != 0 {
		return false
	}
	if c.IP.IsLoopback() || c.IP.IsUnspecified() || c.IP.IsMulticast() || c.IP.IsLinkLocalUnicast() || c.IP.IsLinkLocalMulticast() {
		return false
	}
	return true
}

func extractIPv4(addr net.Addr) (netip.Addr, bool) {
	var ip net.IP
	switch v := addr.(type) {
	case *net.IPNet:
		ip = v.IP
	case *net.IPAddr:
		ip = v.IP
	default:
		return netip.Addr{}, false
	}

	parsed, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	parsed = parsed.Unmap()
	if !parsed.Is4() {
		return netip.Addr{}, false
	}
	return parsed, true
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func validateHost(host string) error {
	if strings.ContainsAny(host, " \t\r\n/@:?#") {
		return fmt.Errorf("%w: %q must be a bare IP or hostname without scheme, port, or path", ErrInvalidHost, host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.IsUnspecified() {
			return fmt.Errorf("%w: %q cannot be an unspecified address", ErrInvalidHost, host)
		}
		return nil
	}
	if len(host) > 253 {
		return fmt.Errorf("%w: hostname exceeds 253 characters", ErrInvalidHost)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("%w: %q is not a valid hostname", ErrInvalidHost, host)
		}
		for i := range len(label) {
			ch := label[i]
			isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
			if !isAlphaNum && ch != '-' {
				return fmt.Errorf("%w: %q contains invalid character %q", ErrInvalidHost, host, ch)
			}
		}
	}
	return nil
}
