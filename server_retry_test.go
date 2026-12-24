//go:build !plan9

package dns

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestAcceptBackoff(t *testing.T) {
	for _, failure := range []error{syscall.EMFILE, fmt.Errorf("accept: %w", syscall.ENFILE)} {
		t.Run(failure.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				listener := scriptedListener{
					accept: func() (net.Conn, error) {
						if calls.Add(1) > 12 {
							return nil, errors.New("too many attempts")
						}
						return nil, failure
					},
					stop: func() {},
				}
				srv, _, done, err := RunLocalServer(nil, listener)
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(300 * time.Millisecond)
				// Attempts at 0, 5, 15, 35, 75 and 155 ms.
				if got := calls.Load(); got != 6 {
					t.Errorf("got %d accepts in 300 ms, want 6", got)
				}
				time.Sleep(2 * time.Second)
				if got := calls.Load(); got != 10 {
					t.Errorf("got %d accepts in 2.3 s, want 10 with a 1 s cap", got)
				}
				start := time.Now()
				if err := srv.Shutdown(); err != nil {
					t.Fatal(err)
				}
				if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
					t.Errorf("Shutdown waited %v for accept retry", elapsed)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestAcceptBackoffReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, peer := net.Pipe()
		_ = peer.Close()
		calls := 0
		s := &Server{Listener: scriptedListener{
			accept: func() (net.Conn, error) {
				calls++
				switch calls {
				case 1, 3:
					return nil, os.ErrDeadlineExceeded
				case 2:
					return server, nil
				default:
					return nil, net.ErrClosed
				}
			},
			stop: func() {},
		}}
		start := time.Now()
		if err := s.ActivateAndServe(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("permanent accept error: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 10*time.Millisecond {
			t.Errorf("two independent accept failures took %v, want 5 ms each", elapsed)
		}
	})
}

type transientPacketConn struct {
	net.PacketConn
	failures         []error
	writeDeadlineSet atomic.Bool
}

func (pc *transientPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(pc.failures) > 0 {
		err := pc.failures[0]
		pc.failures = pc.failures[1:]
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: err}
	}
	return pc.PacketConn.ReadFrom(p)
}

func (pc *transientPacketConn) SetWriteDeadline(time.Time) error {
	pc.writeDeadlineSet.Store(true)
	return errors.New("unexpected deadline on shared UDP socket")
}

func TestUDPReadRetry(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	udpReset := &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNRESET}
	conn := &transientPacketConn{PacketConn: pc, failures: []error{syscall.ENOBUFS, udpReset, os.ErrDeadlineExceeded}}
	srv, addr, _, err := RunLocalServer(conn, nil, func(s *Server) {
		s.Handler = HandlerFunc(HelloServer)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Shutdown() }()
	c := &Client{Timeout: time.Second}
	q := new(Msg).SetQuestion("example.", TypeTXT)
	r, _, err := c.Exchange(q, addr)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Response || r.Id != q.Id || len(r.Extra) != 1 {
		t.Fatalf("unexpected reply: %v", r)
	}
	if conn.writeDeadlineSet.Load() {
		t.Error("response set a write deadline on the shared socket")
	}
	if elapsed := time.Since(start); elapsed < 15*time.Millisecond {
		t.Errorf("retries in %v, want at least 5 ms + 10 ms", elapsed)
	}
}

type noDeadlineConn struct {
	net.Conn
}

func (noDeadlineConn) SetWriteDeadline(time.Time) error {
	return errors.New("write deadlines unsupported")
}

type noDeadlineListener struct {
	net.Listener
}

func (l noDeadlineListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return noDeadlineConn{c}, nil
}

type deadStreamListener struct {
	net.Listener
}

func (deadStreamListener) Accept() (net.Conn, error) {
	return nil, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
}

func TestServerWriteDeadlineUnsupportedAndNegative(t *testing.T) {
	for _, tc := range []struct {
		name         string
		writeTimeout time.Duration
		wrap         bool
	}{
		{"negative disables deadline", -1, false},
		{"unsupported SetWriteDeadline still replies", 200 * time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ln := l
			if tc.wrap {
				ln = noDeadlineListener{l}
			}
			srv, addr, _, err := RunLocalServer(nil, ln, func(s *Server) {
				s.WriteTimeout = tc.writeTimeout
				s.Handler = HandlerFunc(HelloServer)
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = srv.Shutdown() }()
			c := &Client{Net: "tcp", Timeout: time.Second}
			r, _, err := c.Exchange(new(Msg).SetQuestion("example.", TypeTXT), addr)
			if err != nil || !r.Response {
				t.Fatalf("got %v, %v", r, err)
			}
		})
	}
}

func TestAcceptDeadStreamExitsImmediately(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	srv := &Server{Listener: deadStreamListener{l}}
	start := time.Now()
	if err := srv.ActivateAndServe(); err == nil {
		t.Fatal("expected stream ECONNRESET to exit with error")
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Errorf("dead stream listener took %v to exit", elapsed)
	}
}

func TestTypedNilUDPConnPanicsWithoutDeadlock(t *testing.T) {
	srv := &Server{PacketConn: (*net.UDPConn)(nil)}
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		_ = srv.ActivateAndServe()
	}()
	select {
	case v := <-done:
		if v == nil {
			t.Fatal("expected panic on typed-nil *net.UDPConn")
		}
	case <-time.After(time.Second):
		t.Fatal("typed-nil *net.UDPConn deadlocked")
	}
}

func TestShutdownDuringUDPBackoff(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	synctest.Test(t, func(t *testing.T) {
		conn := &transientPacketConn{PacketConn: pc}
		for range 8 {
			conn.failures = append(conn.failures, syscall.ENOBUFS)
		}
		conn.failures = append(conn.failures, net.ErrClosed)
		srv, _, done, err := RunLocalServer(conn, nil)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(320 * time.Millisecond) // Seventh retry is waiting for 320 ms.
		start := time.Now()
		if err := srv.Shutdown(); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed >= 100*time.Millisecond {
			t.Errorf("Shutdown waited %v for UDP retry", elapsed)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
