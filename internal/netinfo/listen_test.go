package netinfo

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestListenExplicitAndFallback(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	t.Run("explicit port 0 allocates free port without fallback", func(t *testing.T) {
		t.Parallel()
		res, err := Listen(ctx, "127.0.0.1", 0, true)
		if err != nil {
			t.Fatalf("Listen() unexpected error: %v", err)
		}
		defer func() {
			if closeErr := res.Listener.Close(); closeErr != nil {
				t.Errorf("close listener: %v", closeErr)
			}
		}()

		if res.Port <= 0 {
			t.Fatalf("Port = %d, want > 0", res.Port)
		}
		if res.FallbackUsed {
			t.Fatalf("FallbackUsed = true, want false")
		}
	})

	t.Run("explicit busy port fails fast", func(t *testing.T) {
		t.Parallel()
		lc := net.ListenConfig{}
		occupant, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("occupy port: %v", err)
		}
		defer func() {
			if closeErr := occupant.Close(); closeErr != nil {
				t.Errorf("close occupant: %v", closeErr)
			}
		}()

		tcpAddr, ok := occupant.Addr().(*net.TCPAddr)
		if !ok {
			t.Fatalf("unexpected addr type %T", occupant.Addr())
		}
		busyPort := tcpAddr.Port
		res, err := Listen(ctx, "127.0.0.1", busyPort, true)
		if err == nil {
			if closeErr := res.Listener.Close(); closeErr != nil {
				t.Errorf("close unexpected listener: %v", closeErr)
			}
			t.Fatalf("expected error binding busy explicit port %d", busyPort)
		}
	})

	t.Run("non-explicit falls back to free port when default port is occupied", func(t *testing.T) {
		t.Parallel()
		lc := net.ListenConfig{}
		occupant, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("occupy port: %v", err)
		}
		defer func() {
			if closeErr := occupant.Close(); closeErr != nil {
				t.Errorf("close occupant: %v", closeErr)
			}
		}()

		tcpAddr, ok := occupant.Addr().(*net.TCPAddr)
		if !ok {
			t.Fatalf("unexpected addr type %T", occupant.Addr())
		}
		busyDefault := tcpAddr.Port
		res, err := listenWithDefault(ctx, "127.0.0.1", 0, false, busyDefault)
		if err != nil {
			t.Fatalf("listenWithDefault() unexpected error: %v", err)
		}
		defer func() {
			if closeErr := res.Listener.Close(); closeErr != nil {
				t.Errorf("close listener: %v", closeErr)
			}
		}()

		if !res.FallbackUsed {
			t.Fatalf("FallbackUsed = false, want true")
		}
		if res.Port == busyDefault || res.Port <= 0 {
			t.Fatalf("Port = %d, want free port != %d", res.Port, busyDefault)
		}
	})

	t.Run("rejects out-of-range ports", func(t *testing.T) {
		t.Parallel()
		for _, port := range []int{-1, 65536, 99999} {
			res, err := Listen(ctx, "127.0.0.1", port, true)
			if !errors.Is(err, ErrInvalidPort) {
				if res != nil {
					if closeErr := res.Listener.Close(); closeErr != nil {
						t.Errorf("close unexpected listener: %v", closeErr)
					}
				}
				t.Fatalf("Listen(port=%d) error = %v, want ErrInvalidPort", port, err)
			}
		}
	})
}
