package netinfo

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestSelectBestIP(t *testing.T) {
	t.Parallel()

	upBcast := net.FlagUp | net.FlagBroadcast
	upP2P := net.FlagUp | net.FlagPointToPoint

	tests := []struct {
		name       string
		candidates []Candidate
		want       string
		wantErr    error
	}{
		{
			name: "prefers macOS en0 over VPN utun and awdl",
			candidates: []Candidate{
				{InterfaceName: "lo0", Flags: net.FlagUp | net.FlagLoopback, IP: netip.MustParseAddr("127.0.0.1")},
				{InterfaceName: "utun4", Flags: upP2P, IP: netip.MustParseAddr("100.88.12.5")},
				{InterfaceName: "bridge100", Flags: upBcast, IP: netip.MustParseAddr("192.168.64.1")},
				{InterfaceName: "en0", Flags: upBcast, IP: netip.MustParseAddr("192.168.1.42")},
				{InterfaceName: "en5", Flags: upBcast, IP: netip.MustParseAddr("192.168.1.99")},
			},
			want: "192.168.1.42",
		},
		{
			name: "prefers Linux wlan over docker and veth",
			candidates: []Candidate{
				{InterfaceName: "docker0", Flags: upBcast, IP: netip.MustParseAddr("172.17.0.1")},
				{InterfaceName: "veth8a3c1f", Flags: upBcast, IP: netip.MustParseAddr("172.18.0.2")},
				{InterfaceName: "tailscale0", Flags: upP2P, IP: netip.MustParseAddr("100.64.1.2")},
				{InterfaceName: "wlp2s0", Flags: upBcast, IP: netip.MustParseAddr("10.0.0.15")},
			},
			want: "10.0.0.15",
		},
		{
			name: "ignores down, loopback, and link-local interfaces",
			candidates: []Candidate{
				{InterfaceName: "en0", Flags: net.FlagBroadcast, IP: netip.MustParseAddr("192.168.1.10")}, // down
				{InterfaceName: "en1", Flags: upBcast, IP: netip.MustParseAddr("169.254.12.34")},          // link-local
				{InterfaceName: "lo0", Flags: net.FlagUp | net.FlagLoopback, IP: netip.MustParseAddr("127.0.0.1")},
				{InterfaceName: "en2", Flags: upBcast, IP: netip.MustParseAddr("172.20.10.2")},
			},
			want: "172.20.10.2",
		},
		{
			name: "ignores IPv6 addresses",
			candidates: []Candidate{
				{InterfaceName: "en0", Flags: upBcast, IP: netip.MustParseAddr("fe80::1")},
				{InterfaceName: "en0", Flags: upBcast, IP: netip.MustParseAddr("2001:db8::1")},
			},
			wantErr: ErrNoLANIP,
		},
		{
			name:       "returns ErrNoLANIP when empty",
			candidates: nil,
			wantErr:    ErrNoLANIP,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := SelectBestIP(tc.candidates)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("SelectBestIP() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SelectBestIP() unexpected error: %v", err)
			}
			if got.String() != tc.want {
				t.Fatalf("SelectBestIP() = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestResolveHostOverride(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		host    string
		want    string
		wantErr bool
	}{
		{name: "valid IPv4", host: "192.168.1.50", want: "192.168.1.50"},
		{name: "valid mDNS hostname", host: "macbook.local", want: "macbook.local"},
		{name: "trimmed whitespace", host: " 10.0.0.5 ", want: "10.0.0.5"},
		{name: "rejects scheme", host: "http://192.168.1.50", wantErr: true},
		{name: "rejects port", host: "192.168.1.50:8080", wantErr: true},
		{name: "rejects unspecified IP", host: "0.0.0.0", wantErr: true},
		{name: "rejects bad label", host: "-bad.local", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ResolveHost(Options{Host: tc.host})
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidHost) {
					t.Fatalf("ResolveHost(%q) error = %v, want ErrInvalidHost", tc.host, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveHost(%q) unexpected error: %v", tc.host, err)
			}
			if got != tc.want {
				t.Fatalf("ResolveHost(%q) = %q, want %q", tc.host, got, tc.want)
			}
		})
	}
}
