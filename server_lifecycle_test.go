package dns

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestServerWriteTimeout(t *testing.T) {
	const timeout = 200 * time.Millisecond
	result := make(chan error, 1)
	srv, addr, _, err := RunLocalTCPServer("127.0.0.1:0", func(s *Server) {
		s.WriteTimeout = timeout
		s.Handler = HandlerFunc(func(w ResponseWriter, _ *Msg) {
			buf := make([]byte, MaxMsgSize)
			for {
				start := time.Now()
				if _, err := w.Write(buf); err != nil {
					elapsed := time.Since(start)
					t.Logf("last write took %v", elapsed)
					if elapsed < timeout/2 || elapsed > 4*timeout {
						t.Errorf("write took %v with a %v timeout", elapsed, timeout)
					}
					result <- err
					return
				}
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Shutdown() }()
	c, err := Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Conn.(*net.TCPConn).SetReadBuffer(1024); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteMsg(new(Msg).SetQuestion("example.", TypeA)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write to stalled peer: %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("write to stalled peer did not time out")
	}
}

// scriptedListener supplies connections and errors without OS scheduling
// delays so the tests can measure deadlines and retry intervals exactly.
type scriptedListener struct {
	accept func() (net.Conn, error)
	stop   func()
}

func (l scriptedListener) Accept() (net.Conn, error) { return l.accept() }
func (l scriptedListener) Close() error              { l.stop(); return nil }
func (l scriptedListener) Addr() net.Addr            { return &net.TCPAddr{} }

type closeObserver struct {
	net.Conn
	onClose func()
}

func (c closeObserver) Close() error {
	c.onClose()
	return c.Conn.Close()
}

func singleConnListener(conn net.Conn) net.Listener {
	queue := make(chan net.Conn, 1)
	queue <- conn
	return scriptedListener{
		accept: func() (net.Conn, error) {
			if c, ok := <-queue; ok {
				return c, nil
			}
			return nil, net.ErrClosed
		},
		stop: sync.OnceFunc(func() { close(queue) }),
	}
}

func TestDefaultWriteTimeoutPerMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, client := net.Pipe()
		defer func() { _ = client.Close() }()
		c := &Conn{Conn: client}
		result := make(chan error, 1)
		srv, _, _, err := RunLocalServer(nil, singleConnListener(server), func(s *Server) {
			s.WriteTimeout = 0
			s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
				if err := w.WriteMsg(new(Msg).SetReply(q)); err != nil {
					result <- err
					return
				}
				time.Sleep(time.Second)
				result <- w.WriteMsg(new(Msg).SetReply(q))
			})
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = srv.Shutdown() }()
		if err := c.WriteMsg(new(Msg).SetQuestion("example.", TypeA)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.ReadMsg(); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		select {
		case err := <-result:
			if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != 3*time.Second {
				t.Errorf("second write returned %v after %v, want timeout after 1s pause + 2s write", err, time.Since(start))
			}
		case <-time.After(4 * time.Second):
			_ = client.Close()
			t.Fatal("second write did not time out")
		}
	})
}

func TestShutdownContextBlockedTLSWrite(t *testing.T) {
	cert, err := tls.X509KeyPair(CertPEMBlock, KeyPEMBlock)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		server, client := net.Pipe()
		c := &Conn{Conn: tls.Client(client, &tls.Config{InsecureSkipVerify: true})}
		defer func() { _ = client.Close() }()
		srv := &Server{WriteTimeout: time.Hour}
		closed := false
		// Observe the transport itself, including whether TLS actually closes it.
		conn := closeObserver{server, func() {
			if !srv.lock.TryRLock() {
				t.Error("Close called while holding the server lock")
			} else {
				srv.lock.RUnlock()
			}
			closed = true
		}}
		srv.Listener = singleConnListener(tls.Server(&conn, &tls.Config{Certificates: []tls.Certificate{cert}}))
		result := make(chan error, 1)
		release := make(chan struct{})
		srv.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
			result <- w.WriteMsg(new(Msg).SetReply(q))
			<-release // Keep the handler from closing the connection itself.
		})
		done := make(chan error, 1)
		go func() { done <- srv.ActivateAndServe() }()
		if err := c.WriteMsg(new(Msg).SetQuestion("example.", TypeA)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatalf("expected a blocked write, got %v", err)
		default:
		}

		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if err := srv.ShutdownContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("ShutdownContext: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 50*time.Millisecond {
			t.Errorf("ShutdownContext took %v with a 50 ms deadline", elapsed)
		}
		synctest.Wait()
		if !closed {
			t.Error("ShutdownContext left the TLS connection open")
			_ = client.Close()
		}
		if err := <-result; err == nil {
			t.Error("write succeeded without a reader")
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestShutdownAfterFailedStart(t *testing.T) {
	t.Run("bad address", func(t *testing.T) {
		s := &Server{Net: "tcp", Addr: "127.0.0.1:99999"}
		if err := s.ListenAndServe(); err == nil {
			t.Fatal("ListenAndServe succeeded with an invalid port")
		}
		done := make(chan error, 1)
		go func() { done <- s.Shutdown() }()
		select {
		case err := <-done:
			if err == nil {
				t.Error("Shutdown succeeded on an unstarted server")
			}
		case <-time.After(time.Second):
			t.Fatal("Shutdown blocked after ListenAndServe failed")
		}
	})
	t.Run("incompatible reader", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pc.Close() }()
		s := &Server{
			PacketConn:     struct{ net.PacketConn }{pc},
			DecorateReader: func(r Reader) Reader { return struct{ Reader }{r} },
		}
		if err := s.ActivateAndServe(); err == nil {
			t.Fatal("ActivateAndServe accepted a reader without ReadPacketConn")
		}
		if s.isStarted() {
			t.Error("failed activation left the server marked as started")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()
		if err := s.ShutdownContext(ctx); errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("ShutdownContext blocked after ActivateAndServe failed")
		}
	})
}

func TestShutdownContextHijackedTransfer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, client := net.Pipe()
		defer func() { _ = client.Close() }()
		defer func() { _ = server.Close() }()
		c := &Conn{Conn: client}
		result := make(chan error, 1)
		release := make(chan struct{})
		srv, _, done, err := RunLocalServer(nil, singleConnListener(server), func(s *Server) {
			s.WriteTimeout = 2 * time.Second
			s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
				ch := make(chan *Envelope)
				go func() { result <- new(Transfer).Out(w, q, ch) }()
				ch <- &Envelope{RR: xfrTestData}
				close(ch)
				w.Hijack()
				<-release
			})
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.WriteMsg(new(Msg).SetAxfr("miek.nl.")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if err := srv.ShutdownContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("ShutdownContext: %v", err)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if m, err := c.ReadMsg(); err != nil || len(m.Answer) != len(xfrTestData) {
			t.Fatalf("hijacked transfer interrupted: %v", err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	})
}
