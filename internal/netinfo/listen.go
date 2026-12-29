package netinfo

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
)

const (
	// DefaultPort is tried first when the user does not specify --port.
	DefaultPort = 8080
	// DefaultBindAddr binds on all local interfaces so LAN phones can connect.
	DefaultBindAddr = "0.0.0.0"
)

// ErrInvalidPort indicates a port number outside the valid TCP range [0, 65535].
var ErrInvalidPort = errors.New("invalid TCP port")

// ListenResult holds the active TCP listener and resolved port metadata.
type ListenResult struct {
	Listener     net.Listener
	Port         int
	FallbackUsed bool
}

// Listen opens a TCP listener on bindAddr (default "0.0.0.0").
// If explicitPort is true, it binds strictly to requestedPort and fails fast if busy.
// If explicitPort is false, it tries DefaultPort (8080) and automatically falls back
// to an OS-assigned free port (:0) when DefaultPort is unavailable.
func Listen(ctx context.Context, bindAddr string, requestedPort int, explicitPort bool) (*ListenResult, error) {
	return listenWithDefault(ctx, bindAddr, requestedPort, explicitPort, DefaultPort)
}

func listenWithDefault(ctx context.Context, bindAddr string, requestedPort int, explicitPort bool, defaultPort int) (*ListenResult, error) {
	if bindAddr == "" {
		bindAddr = DefaultBindAddr
	}
	if requestedPort < 0 || requestedPort > 65535 {
		return nil, fmt.Errorf("%w: %d (must be between 0 and 65535)", ErrInvalidPort, requestedPort)
	}

	lc := net.ListenConfig{}

	if explicitPort {
		addr := net.JoinHostPort(bindAddr, strconv.Itoa(requestedPort))
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("listen on %s: %w", addr, err)
		}
		port, portErr := listenerPort(ln)
		if portErr != nil {
			return nil, errors.Join(portErr, ln.Close())
		}
		return &ListenResult{
			Listener:     ln,
			Port:         port,
			FallbackUsed: false,
		}, nil
	}

	primaryAddr := net.JoinHostPort(bindAddr, strconv.Itoa(defaultPort))
	if ln, primaryErr := lc.Listen(ctx, "tcp", primaryAddr); primaryErr == nil {
		port, portErr := listenerPort(ln)
		if portErr != nil {
			return nil, errors.Join(portErr, ln.Close())
		}
		return &ListenResult{
			Listener:     ln,
			Port:         port,
			FallbackUsed: false,
		}, nil
	}

	fallbackAddr := net.JoinHostPort(bindAddr, "0")
	ln, err := lc.Listen(ctx, "tcp", fallbackAddr)
	if err != nil {
		return nil, fmt.Errorf("listen on fallback %s: %w", fallbackAddr, err)
	}
	port, err := listenerPort(ln)
	if err != nil {
		return nil, errors.Join(err, ln.Close())
	}
	return &ListenResult{
		Listener:     ln,
		Port:         port,
		FallbackUsed: true,
	}, nil
}

func listenerPort(ln net.Listener) (int, error) {
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("unexpected listener address type %T", ln.Addr())
	}
	return tcpAddr.Port, nil
}
