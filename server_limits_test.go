package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type stalledFrame struct {
	net.Conn
	body chan int
}

func (c stalledFrame) Read(p []byte) (int, error) {
	if len(p) > 2 {
		c.body <- len(p)
	}
	return c.Conn.Read(p)
}

func TestReadTCPStalledFrames(t *testing.T) {
	const count = 100
	s := &Server{started: true}
	body := make(chan int, count)
	var wg sync.WaitGroup
	clients := make([]net.Conn, count)
	defer func() {
		for _, c := range clients {
			_ = c.Close()
		}
		wg.Wait()
	}()
	for i := range clients {
		server, client := net.Pipe()
		clients[i] = client
		wg.Go(func() {
			defer func() { _ = server.Close() }()
			_, _ = s.readTCP(stalledFrame{server, body}, 5*time.Second)
		})
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for _, c := range clients {
		if _, err := c.Write([]byte{0xff, 0xff}); err != nil {
			t.Fatal(err)
		}
	}
	largest := 0
	for range count {
		select {
		case size := <-body:
			largest = max(largest, size)
		case <-time.After(5 * time.Second):
			t.Fatal("body read never started")
		}
	}
	runtime.ReadMemStats(&after)
	total := after.TotalAlloc - before.TotalAlloc
	t.Logf("%d stalled reads allocated %d bytes, largest initial body read %d", count, total, largest)
	if largest > 1024 || total > 1<<20 {
		t.Fatal("reserved too much memory before receiving any payload")
	}
}

func TestReadTCPFrameBoundaries(t *testing.T) {
	s := new(Server)
	for _, size := range []int{1, 64, 512, 513, 4096, 4097, 16384, 16385, MaxMsgSize} {
		frame := framedMessage(bytes.Repeat([]byte{0xab}, size))
		c := new(frameReader)
		c.r.Reset(append(frame, 0, 1, 42))
		p, err := s.readTCP(c, time.Second)
		if err != nil || !bytes.Equal(p, frame[2:]) || c.r.Len() != 3 || (size <= 512 && cap(p) != size) {
			t.Fatalf("size %d: read %d (cap %d), left %d: %v", size, len(p), cap(p), c.r.Len(), err)
		}
		for _, n := range []int{1, 512, 4096, 16384, size - 1} {
			if n == 0 || n >= size {
				continue
			}
			c.r.Reset(frame[:2+n])
			if p, err := s.readTCP(c, time.Second); p != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated at %d/%d: read %d, %v", n, size, len(p), err)
			}
		}
	}
}

// Queue the entire burst so the kernel cannot discard packets before the
// server sees them. A read reserves a slot in the application just as a
// reader decorator can do before MsgAcceptFunc runs.
type packetBurst struct {
	net.PacketConn
	packets  chan []byte
	reserved atomic.Int32
}

func (pc *packetBurst) LocalAddr() net.Addr { return &net.UDPAddr{} }
func (pc *packetBurst) Close() error        { return nil }
func (pc *packetBurst) SetReadDeadline(d time.Time) error {
	if d.Equal(aLongTimeAgo) {
		close(pc.packets)
	}
	return nil
}
func (pc *packetBurst) ReadFrom(p []byte) (int, net.Addr, error) {
	b, ok := <-pc.packets
	if !ok {
		return 0, nil, net.ErrClosed
	}
	if len(b) >= headerSize {
		pc.reserved.Add(1)
	}
	return copy(p, b), &net.UDPAddr{}, nil
}
func (*packetBurst) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

func TestMaxUDPInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const burst, limit = 3000, 32
		pc := &packetBurst{packets: make(chan []byte, burst)}
		wire := packRequest(t, new(Msg).SetQuestion("example.", TypeA))
		hold := make(chan struct{})
		var accepted, handled, invalid atomic.Int32
		before := runtime.NumGoroutine()
		srv, _, done, err := RunLocalServer(pc, nil, func(s *Server) {
			s.MaxUDPInFlight = limit
			s.MsgAcceptFunc = func(Header) MsgAcceptAction {
				accepted.Add(1)
				return MsgAccept
			}
			s.MsgInvalidFunc = func(b []byte, _ error) {
				if len(b) >= headerSize {
					pc.reserved.Add(-1)
					invalid.Add(1)
				}
			}
			s.Handler = HandlerFunc(func(_ ResponseWriter, q *Msg) {
				handled.Add(1)
				<-hold
				if q.Question[0].Name != "example." {
					t.Error("overwritten question")
				}
				pc.reserved.Add(-1)
			})
		})
		if err != nil {
			t.Fatal(err)
		}
		pc.packets <- wire[:1]
		pc.packets <- wire[:headerSize]
		synctest.Wait()
		for range burst {
			pc.packets <- wire
		}
		synctest.Wait()
		if got := handled.Load(); got != limit {
			t.Errorf("started %d handlers, want %d", got, limit)
		}
		if n := runtime.NumGoroutine() - before; n > limit+5 {
			t.Errorf("burst added %d goroutines for limit %d", n, limit)
		}
		close(hold)
		synctest.Wait()
		if got := handled.Load(); got != burst || invalid.Load() != 1 || accepted.Load() != got+1 || pc.reserved.Load() != 0 {
			t.Errorf("accepted %d, handled %d, invalid %d, slots left %d", accepted.Load(), got, invalid.Load(), pc.reserved.Load())
		}
		if err := srv.Shutdown(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestMaxTCPConnections(t *testing.T) {
	const count, limit = 200, 16
	var opened atomic.Int32
	srv, addr, done, err := RunLocalTCPServer("127.0.0.1:0", func(s *Server) {
		s.MaxTCPConnections = limit
		s.DecorateReader = func(r Reader) Reader { opened.Add(1); return r }
		s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) { _ = w.WriteMsg(new(Msg).SetReply(q)) })
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Shutdown() }()
	var wg sync.WaitGroup
	live := make(chan *Conn, count)
	// Spread connection establishment across the listener backlog.
	dials := make(chan struct{}, 20)
	for range count {
		wg.Go(func() {
			dials <- struct{}{}
			defer func() { <-dials }()
			c, err := DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				t.Error(err)
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			q := new(Msg).SetQuestion("example.", TypeA)
			if err := c.WriteMsg(q); err == nil {
				if r, err := c.ReadMsg(); err == nil && r.Id == q.Id {
					live <- c
					return
				} else if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("bad reply or stalled peer: %v", err)
				}
			}
			_ = c.Close()
		})
	}
	wg.Wait()
	close(live)
	srv.lock.RLock()
	tracked := len(srv.conns)
	srv.lock.RUnlock()
	if len(live) != limit || tracked != limit || opened.Load() != limit {
		t.Errorf("live %d, tracked %d, served %d, limit %d", len(live), tracked, opened.Load(), limit)
	}
	for c := range live {
		_ = c.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.lock.RLock()
		n := len(srv.conns)
		srv.lock.RUnlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d slots still held", n)
		}
		time.Sleep(time.Millisecond)
	}
	c := &Client{Net: "tcp", Timeout: time.Second}
	if _, _, err := c.Exchange(new(Msg).SetQuestion("example.", TypeA), addr); err != nil {
		t.Fatal(err)
	}
	if err := srv.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(srv.conns) != 0 {
		t.Fatal("connections left after shutdown")
	}
}

func sendPipelineQuery(t *testing.T, c *Conn, id uint16) {
	t.Helper()
	q := new(Msg).SetQuestion("example.", TypeA)
	q.Id = id
	if err := c.WriteMsg(q); err != nil {
		t.Fatal(err)
	}
}

func readPipelineReply(t *testing.T, c *Conn, id uint16) {
	t.Helper()
	r, err := c.ReadMsg()
	if err != nil || !r.Response || r.Id != id || len(r.Question) != 1 || r.Question[0].Name != "example." {
		t.Fatalf("want reply %d, got %v, %v", id, r, err)
	}
}

func TestTCPPipelineOrder(t *testing.T) {
	for _, limit := range []int{0, 1, 2} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, client := net.Pipe()
				c := &Conn{Conn: client}
				defer func() { _ = client.Close() }()
				s, _, _, err := RunLocalServer(nil, singleConnListener(server), func(s *Server) {
					s.MaxTCPInFlightPerConn = limit
					s.MaxTCPQueries = 2
					s.WriteTimeout = time.Second
					s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
						if q.Id == 1 {
							time.Sleep(300 * time.Millisecond)
						} else {
							time.Sleep(time.Millisecond)
						}
						if err := w.WriteMsg(new(Msg).SetReply(q)); err != nil {
							t.Error(err)
						}
					})
				})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = s.Shutdown() }()
				start := time.Now()
				sendPipelineQuery(t, c, 1)
				sent := make(chan error, 1)
				go func() {
					q := new(Msg).SetQuestion("example.", TypeA)
					q.Id = 2
					err := c.WriteMsg(q)
					sent <- err
				}()
				if limit > 1 {
					readPipelineReply(t, c, 2)
					if elapsed := time.Since(start); elapsed >= 50*time.Millisecond {
						t.Errorf("fast query took %v", elapsed)
					}
					readPipelineReply(t, c, 1)
				} else {
					readPipelineReply(t, c, 1)
					readPipelineReply(t, c, 2)
				}
				if err := <-sent; err != nil {
					t.Fatal(err)
				}
				if _, err := c.ReadMsg(); !errors.Is(err, io.EOF) {
					t.Fatalf("MaxTCPQueries: %v", err)
				}
			})
		})
	}
}

// A write deadline belongs to the whole connection. Catch changes even
// when the transport itself serializes concurrent Write calls.
type checkedWrites struct {
	net.Conn
	t       *testing.T
	writing atomic.Bool
}

func (c *checkedWrites) SetWriteDeadline(d time.Time) error {
	if c.writing.Load() {
		c.t.Error("changed deadline during write")
	}
	return c.Conn.SetWriteDeadline(d)
}

func (c *checkedWrites) Write(p []byte) (int, error) {
	if c.writing.Swap(true) {
		c.t.Error("concurrent TCP frames")
	}
	defer c.writing.Store(false)
	return c.Conn.Write(p)
}

func TestTCPPipelineWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const limit, count = 4, 32
		server, client := net.Pipe()
		c := &Conn{Conn: client}
		defer func() { _ = client.Close() }()
		release := make(chan struct{})
		var active, handled atomic.Int32
		s, _, _, err := RunLocalServer(nil, singleConnListener(&checkedWrites{Conn: server, t: t}), func(s *Server) {
			s.MaxTCPInFlightPerConn = limit
			s.MaxTCPQueries = count
			s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
				if active.Add(1) > limit {
					t.Error("exceeded pipeline depth")
				}
				defer active.Add(-1)
				handled.Add(1)
				<-release
				if err := w.WriteMsg(new(Msg).SetReply(q)); err != nil {
					t.Error(err)
				}
			})
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Shutdown() }()
		sent := make(chan error, 1)
		go func() {
			for i := range count {
				q := new(Msg).SetQuestion("example.", TypeA)
				q.Id = uint16(i)
				if err := c.WriteMsg(q); err != nil {
					sent <- err
					return
				}
			}
			sent <- nil
		}()
		synctest.Wait()
		if got := active.Load(); got != limit {
			t.Errorf("started %d handlers, want %d", got, limit)
		}
		close(release)
		seen := make(map[uint16]bool)
		for range count {
			r, err := c.ReadMsg()
			if err != nil || !r.Response || r.Id >= count || seen[r.Id] {
				t.Fatalf("bad or repeated frame: %v %v", r, err)
			}
			seen[r.Id] = true
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
		if handled.Load() != count {
			t.Errorf("handled %d queries", handled.Load())
		}
	})
}

func TestTCPPipelineDrain(t *testing.T) {
	for _, action := range []string{"hijack", "close", "shutdown"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, client := net.Pipe()
				defer func() { _ = client.Close(); _ = server.Close() }()
				c := &Conn{Conn: client}
				release := make(chan struct{})
				finished := make(chan error, 1)
				owner := make(chan ResponseWriter, 1)
				s, _, done, err := RunLocalServer(nil, singleConnListener(server), func(s *Server) {
					s.MaxTCPConnections = 1
					s.MaxTCPInFlightPerConn = 3 // leave a pending read
					s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
						if q.Id == 1 {
							<-release
							if err := w.WriteMsg(new(Msg).SetReply(q)); err != nil {
								t.Error(err)
							}
							return
						}
						switch action {
						case "hijack":
							w.Hijack()
							owner <- w
							finished <- nil
						case "close":
							finished <- w.Close()
						case "shutdown":
							<-release
						}
					})
				})
				if err != nil {
					t.Fatal(err)
				}
				sendPipelineQuery(t, c, 1)
				sendPipelineQuery(t, c, 2)
				if action == "shutdown" {
					go func() { finished <- s.ShutdownContext(t.Context()) }()
				}
				synctest.Wait()
				if len(finished) != 0 || len(s.conns) != 1 {
					t.Error("connection released with handler still running")
				}
				close(release)
				readPipelineReply(t, c, 1)
				if err := <-finished; err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if len(s.conns) != 0 {
					t.Fatal("connection still tracked after drain")
				}
				if action != "shutdown" {
					if err := s.Shutdown(); err != nil {
						t.Fatal(err)
					}
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if action == "hijack" {
					w := <-owner
					q := new(Msg).SetAxfr("miek.nl.")
					ch := make(chan *Envelope, 1)
					ch <- &Envelope{RR: xfrTestData}
					close(ch)
					go func() { finished <- new(Transfer).Out(w, q, ch) }()
					if m, err := c.ReadMsg(); err != nil || len(m.Answer) != len(xfrTestData) {
						t.Fatalf("hijacked transfer: %v", err)
					}
					if err := <-finished; err != nil {
						t.Fatal(err)
					}
					if err := w.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := c.ReadMsg(); !errors.Is(err, io.EOF) {
					t.Fatalf("connection left open: %v", err)
				}
			})
		})
	}
}

func TestTCPPipelineShutdownExpiry(t *testing.T) {
	started := make(chan struct{}, 2)
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	c := &Conn{Conn: client}
	s, _, done, err := RunLocalServer(nil, singleConnListener(server), func(s *Server) {
		s.MaxTCPInFlightPerConn = 2
		s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
			started <- struct{}{}
			if err := w.WriteMsg(new(Msg).SetReply(q)); err == nil {
				t.Error("unexpected write success")
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	sendPipelineQuery(t, c, 1)
	sendPipelineQuery(t, c, 2)
	<-started
	<-started
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := s.ShutdownContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(s.conns) != 0 {
		t.Fatal("blocked writers left a connection behind")
	}
}

func TestTCPPipelineLoopback(t *testing.T) {
	s, addr, _, err := RunLocalTCPServer("127.0.0.1:0", func(s *Server) {
		s.MaxTCPInFlightPerConn = 2
		s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
			if q.Id == 1 {
				time.Sleep(300 * time.Millisecond)
			} else {
				time.Sleep(time.Millisecond)
			}
			if err := w.WriteMsg(new(Msg).SetReply(q)); err != nil {
				t.Error(err)
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Shutdown() }()
	c, err := Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	sendPipelineQuery(t, c, 1)
	sendPipelineQuery(t, c, 2)
	readPipelineReply(t, c, 2)
	fast := time.Since(start)
	readPipelineReply(t, c, 1)
	t.Logf("fast reply %v, slow reply %v", fast, time.Since(start))
	if fast >= 50*time.Millisecond {
		t.Errorf("fast query took %v", fast)
	}
}

func TestTCPPipelineSignedReplies(t *testing.T) {
	cert, err := tls.X509KeyPair(CertPEMBlock, KeyPEMBlock)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	addr := runTsigServer(t, "tcp", func(w ResponseWriter, q *Msg) {
		if q.Id == 1 {
			<-release
		}
		m := new(Msg).SetReply(q)
		m.SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
		if err := w.WriteMsg(m); err != nil {
			t.Error(err)
		}
	}, func(s *Server) {
		s.MaxTCPInFlightPerConn = 2
		s.MaxTCPConnections = 1
		s.Listener = tls.NewListener(s.Listener, &tls.Config{Certificates: []tls.Certificate{cert}})
	})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	c, err := DialWithTLS("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	// Keep the request MACs separately while sharing the same transport.
	first := &Conn{Conn: c.Conn, TsigSecret: tsigSecret}
	second := &Conn{Conn: c.Conn, TsigSecret: tsigSecret}
	for i, conn := range []*Conn{first, second} {
		q := new(Msg).SetQuestion("example.", TypeA)
		q.Id = uint16(i + 1)
		q.SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
		if err := conn.WriteMsg(q); err != nil {
			t.Fatal(err)
		}
	}
	readPipelineReply(t, second, 2)
	unblock()
	readPipelineReply(t, first, 1)
}

func TestUDPShutdownAtLimit(t *testing.T) {
	const limit = 32
	hold := make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	var started, finished atomic.Int32
	full := make(chan struct{})
	s, addr, done, err := RunLocalUDPServer("127.0.0.1:0", func(s *Server) {
		s.MaxUDPInFlight = limit
		s.Handler = HandlerFunc(func(ResponseWriter, *Msg) {
			if started.Add(1) == limit {
				close(full)
			}
			<-hold
			finished.Add(1)
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { release(); _ = s.Shutdown() }()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	wire := packRequest(t, new(Msg).SetQuestion("example.", TypeA))
	for range 3000 {
		if _, err := c.Write(wire); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-full:
	case <-time.After(2 * time.Second):
		t.Fatalf("only %d handlers started", started.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.ShutdownContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown while full: %v", err)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if started.Load() != limit || finished.Load() != limit {
		t.Fatalf("started %d, finished %d", started.Load(), finished.Load())
	}
}

func TestTCPPipelineCompetingClose(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	c := &Conn{Conn: client}
	started := make(chan struct{}, 2)
	stop := make(chan struct{})
	results := make(chan error, 2)
	s, _, _, err := RunLocalServer(nil, singleConnListener(server), func(s *Server) {
		s.MaxTCPInFlightPerConn = 2
		s.Handler = HandlerFunc(func(w ResponseWriter, _ *Msg) {
			started <- struct{}{}
			<-stop
			results <- w.Close()
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Shutdown() }()
	sendPipelineQuery(t, c, 1)
	sendPipelineQuery(t, c, 2)
	<-started
	<-started
	close(stop)
	first, second := <-results, <-results
	if !errors.Is(first, net.ErrClosed) || second != nil {
		t.Fatalf("competing closes: %v and %v", first, second)
	}
}

func TestTCPPipelineCloseWhileWriting(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	c := &Conn{Conn: client}
	result := make(chan error, 1)
	s, _, _, err := RunLocalServer(nil, singleConnListener(server), func(s *Server) {
		s.MaxTCPInFlightPerConn = 2
		s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
			go func() { result <- w.WriteMsg(new(Msg).SetReply(q)) }()
			if err := w.Close(); err != nil {
				t.Error(err)
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Shutdown() }()
	sendPipelineQuery(t, c, 1)
	if err := <-result; err == nil {
		t.Error("unexpected write success")
	}
}

// servePipe serves one in-memory connection until the synctest bubble ends.
func servePipe(t *testing.T, conn func(net.Conn) net.Conn, opts func(*Server)) (*Server, *Conn) {
	server, client := net.Pipe()
	if conn != nil {
		server = conn(server)
	}
	s, _, _, err := RunLocalServer(nil, singleConnListener(server), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = s.Shutdown() })
	return s, &Conn{Conn: client}
}

// A peer that stalled part of the way through a reply must not be sent the
// next one as the rest of it.
func TestTCPNoReplyAfterCutFrame(t *testing.T) {
	for _, limit := range []int{1, 2} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, c := servePipe(t, nil, func(s *Server) {
					s.MaxTCPInFlightPerConn = limit
					s.WriteTimeout = time.Second
					s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
						if q.Id != 1 {
							time.Sleep(1500 * time.Millisecond) // reply 1 has failed
						}
						_ = w.WriteMsg(new(Msg).SetReply(q))
					})
				})
				sendPipelineQuery(t, c, 1)
				q := new(Msg).SetQuestion("example.", TypeA)
				q.Id = 2
				go func() { _ = c.WriteMsg(q) }()
				if _, err := io.ReadFull(c.Conn, make([]byte, 10)); err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Second)
				if n, err := c.Conn.Read(make([]byte, 512)); n != 0 || err != io.EOF {
					t.Errorf("read %d octets after a cut frame: %v", n, err)
				}
			})
		})
	}
}

// slotReader waits for a slot that a running handler may hold.
type slotReader struct {
	Reader
	slots chan struct{}
}

func (r slotReader) ReadTCP(c net.Conn, timeout time.Duration) ([]byte, error) {
	b, err := r.Reader.ReadTCP(c, timeout)
	if err == nil {
		r.slots <- struct{}{}
	}
	return b, err
}

// Neither Close nor Hijack may wait for a reader that waits for the handler.
func TestTCPPipelineBlockedReader(t *testing.T) {
	for _, hijack := range []bool{false, true} {
		t.Run(fmt.Sprintf("hijack=%v", hijack), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				slots, returned, owner := make(chan struct{}, 1), make(chan uint16, 2), make(chan ResponseWriter, 1)
				_, c := servePipe(t, nil, func(s *Server) {
					s.MaxTCPInFlightPerConn = 2
					s.DecorateReader = func(r Reader) Reader { return slotReader{r, slots} }
					s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
						defer func() { returned <- q.Id; <-slots }()
						if q.Id == 2 {
							if err := w.WriteMsg(new(Msg).SetReply(q)); err == nil {
								t.Error("replied on a connection that was given away")
							}
							return
						}
						time.Sleep(time.Millisecond) // the reader now has query 2
						if hijack {
							w.Hijack()
							owner <- w
						} else if err := w.Close(); err != nil {
							t.Error(err)
						}
					})
				})
				sendPipelineQuery(t, c, 1)
				sendPipelineQuery(t, c, 2)
				go func() { _, _ = io.Copy(io.Discard, c.Conn) }()
				for want := range uint16(2) {
					select {
					case id := <-returned:
						if id != want+1 {
							t.Errorf("handler %d returned first", id)
						}
					case <-time.After(time.Second):
						<-slots // end the deadlock
						t.Fatalf("query %d holds its slot forever", want+1)
					}
				}
				if hijack {
					_ = (<-owner).Close()
				}
			})
		})
	}
}

type noDeadlines struct{ net.Conn }

func (noDeadlines) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (noDeadlines) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

func TestTCPPipelineNoDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, c := servePipe(t, func(c net.Conn) net.Conn { return noDeadlines{c} }, func(s *Server) {
			s.MaxTCPInFlightPerConn = 2
			s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
				w.Hijack()
				_ = w.WriteMsg(new(Msg).SetReply(q))
				_ = w.Close()
			})
		})
		_ = c.SetDeadline(time.Now().Add(time.Second))
		sendPipelineQuery(t, c, 1)
		readPipelineReply(t, c, 1)
		if _, err := c.ReadMsg(); !errors.Is(err, io.EOF) {
			t.Errorf("connection left open: %v", err)
		}
	})
}

// keyUpdates fails when TLS could not have answered a key update that came
// with the data read (RFC 9846 §4.7.3), or could block on it forever.
type keyUpdates struct {
	net.Conn
	t        *testing.T
	deadline atomic.Pointer[time.Time]
}

func (c *keyUpdates) SetWriteDeadline(d time.Time) error {
	c.deadline.Store(&d)
	return c.Conn.SetWriteDeadline(d)
}

func (c *keyUpdates) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if d := c.deadline.Load(); n > 0 && (d == nil || !time.Now().Before(*d)) {
		c.t.Errorf("read returned at %v with write deadline %v", time.Now(), d)
	}
	return n, err
}

// The connection is idle only after the last reply (RFC 7766 §3).
func TestTCPPipelineIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, c := servePipe(t, func(c net.Conn) net.Conn { return &keyUpdates{Conn: c, t: t} }, func(s *Server) {
			s.MaxTCPInFlightPerConn = 3
			s.WriteTimeout = time.Second
			s.IdleTimeout = func() time.Duration { return 4 * time.Second }
			s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
				if q.Id == 1 {
					time.Sleep(30 * time.Second)
				}
				time.Sleep(time.Millisecond) // the next read has started
				if err := w.WriteMsg(new(Msg).SetReply(q)); err != nil {
					t.Error(err)
				}
			})
		})
		sendPipelineQuery(t, c, 1)
		for _, wait := range []time.Duration{3, 3, 17} { // after WriteTimeout, then after IdleTimeout
			time.Sleep(wait * time.Second)
			sendPipelineQuery(t, c, 2)
			readPipelineReply(t, c, 2)
		}
		readPipelineReply(t, c, 1)
		time.Sleep(3 * time.Second)
		sendPipelineQuery(t, c, 3)
		readPipelineReply(t, c, 3)
		start := time.Now()
		if _, err := c.ReadMsg(); !errors.Is(err, io.EOF) || time.Since(start) != 4*time.Second {
			t.Errorf("closed after %v idle: %v", time.Since(start), err)
		}
	})
}

func TestTCPPipelineShutdownWhileBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, c := servePipe(t, nil, func(s *Server) {
			s.MaxTCPInFlightPerConn = 2
			s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
				time.Sleep(20 * time.Second)
				_ = w.WriteMsg(new(Msg).SetReply(q))
			})
		})
		sendPipelineQuery(t, c, 1)
		start, done := time.Now(), make(chan error, 1)
		go func() { done <- s.Shutdown() }()
		readPipelineReply(t, c, 1)
		if err := <-done; err != nil || time.Since(start) != 20*time.Second {
			t.Errorf("shutdown took %v: %v", time.Since(start), err)
		}
	})
}

// lateReader hands a query over a moment after reading it.
type lateReader struct {
	Reader
	read *atomic.Int32
}

func (r lateReader) ReadTCP(c net.Conn, timeout time.Duration) ([]byte, error) {
	b, err := r.Reader.ReadTCP(c, timeout)
	if err == nil {
		r.read.Add(1)
		time.Sleep(2 * time.Millisecond)
	}
	return b, err
}

// A query already read when another handler closes must not disappear.
func TestTCPPipelineServesEveryQuery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var read, served atomic.Int32
		_, c := servePipe(t, nil, func(s *Server) {
			s.MaxTCPInFlightPerConn = 2
			s.DecorateReader = func(r Reader) Reader { return lateReader{r, &read} }
			s.Handler = HandlerFunc(func(w ResponseWriter, _ *Msg) {
				served.Add(1)
				time.Sleep(time.Millisecond) // the reader now has query 2
				_ = w.Close()
			})
		})
		sendPipelineQuery(t, c, 1)
		sendPipelineQuery(t, c, 2)
		time.Sleep(time.Second)
		if read.Load() != 2 || served.Load() != 2 {
			t.Errorf("read %d queries, served %d", read.Load(), served.Load())
		}
	})
}

type keepingWriter struct {
	Writer
	kept *[][]byte
}

func (w keepingWriter) Write(p []byte) (int, error) {
	*w.kept = append(*w.kept, p)
	return w.Writer.Write(p)
}

func TestDecoratedWriterOwnsReplies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const count = 50
		var kept [][]byte
		s, c := servePipe(t, nil, func(s *Server) {
			s.DecorateWriter = func(w Writer) Writer { return keepingWriter{w, &kept} }
			s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) { _ = w.WriteMsg(new(Msg).SetReply(q)) })
		})
		for id := range uint16(count) {
			sendPipelineQuery(t, c, id)
			readPipelineReply(t, c, id)
		}
		_ = s.Shutdown()
		if len(kept) != count {
			t.Fatalf("decorator saw %d of %d replies", len(kept), count)
		}
		for id, b := range kept {
			if m := new(Msg); m.Unpack(b) != nil || int(m.Id) != id {
				t.Fatalf("reply %d overwritten with reply %d", id, m.Id)
			}
		}
	})
}
