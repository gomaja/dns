package dns

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// replyPackets delivers one datagram per Read, then EOF instead of blocking.
type replyPackets struct {
	*net.UDPConn
	packets [][]byte
}

func (c *replyPackets) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *replyPackets) SetReadDeadline(time.Time) error  { return nil }
func (c *replyPackets) SetWriteDeadline(time.Time) error { return nil }
func (c *replyPackets) Write(p []byte) (int, error)      { return len(p), nil }

func (c *replyPackets) Read(p []byte) (int, error) {
	if len(c.packets) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.packets[0])
	c.packets = c.packets[1:]
	return n, nil
}

func TestClientUDPStrays(t *testing.T) {
	q := new(Msg).SetQuestion("example.com.", TypeA)
	r := new(Msg).SetReply(q)
	good := packRequest(t, r)
	r.Id++
	old := packRequest(t, r)
	query := packRequest(t, q)
	for _, tc := range []struct {
		name   string
		packet []byte
	}{
		{"empty", nil},
		{"runt", good[:3]},
		{"short header", good[:11]},
		{"wrong ID", old},
		{"malformed wrong ID", old[:13]},
		{"query", query},
		{"malformed query", query[:13]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &Conn{Conn: &replyPackets{packets: [][]byte{tc.packet, good}}}
			got, _, err := new(Client).ExchangeWithConn(q, conn)
			if err != nil || got == nil || !got.Response || got.Id != q.Id {
				t.Fatalf("got %v, %v, want the second datagram", got, err)
			}
		})
	}

	t.Run("corrupt matching reply", func(t *testing.T) {
		conn := &Conn{Conn: &replyPackets{packets: [][]byte{good[:13], good}}}
		got, _, err := new(Client).ExchangeWithConn(q, conn)
		if err == nil || got == nil || !got.Response || got.Id != q.Id {
			t.Fatalf("got %v, %v, want partial reply and unpack error", got, err)
		}
	})
	t.Run("raw read", func(t *testing.T) {
		conn := &Conn{Conn: &replyPackets{packets: [][]byte{good[:3], query}}}
		if _, err := conn.ReadMsg(); err != ErrShortRead {
			t.Fatalf("runt: got %v, want ErrShortRead", err)
		}
		if m, err := conn.ReadMsg(); err != nil || m.Response {
			t.Fatalf("query: got %v, %v", m, err)
		}
	})
}

func clientMatchServer(t *testing.T, network string, handler HandlerFunc) (*Client, string) {
	t.Helper()
	c := &Client{Net: network, Timeout: 2 * time.Second}
	run := RunLocalTCPServer
	var config *tls.Config
	switch network {
	case "udp":
		run = RunLocalUDPServer
	case "tcp-tls":
		cert, err := tls.X509KeyPair(CertPEMBlock, KeyPEMBlock)
		if err != nil {
			t.Fatal(err)
		}
		config = &tls.Config{Certificates: []tls.Certificate{cert}}
		c.TLSConfig = &tls.Config{InsecureSkipVerify: true}
	}
	s, addr, done, err := run("127.0.0.1:0", func(s *Server) {
		s.Handler = handler
		if config != nil {
			s.Listener = tls.NewListener(s.Listener, config)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return c, addr
}

func TestClientQuestion(t *testing.T) {
	for _, network := range []string{"udp", "tcp", "tcp-tls"} {
		for _, tc := range []struct {
			name   string
			change func(*Msg)
			want   error
		}{
			{"name", func(r *Msg) { r.Question[0].Name = "other.com." }, ErrQuestion},
			{"type", func(r *Msg) { r.Question[0].Qtype = TypeAAAA }, ErrQuestion},
			{"class", func(r *Msg) { r.Question[0].Qclass = ClassCHAOS }, ErrQuestion},
			{"count", func(r *Msg) { r.Question = append(r.Question, r.Question[0]) }, ErrQuestion},
			{"mixed case", func(r *Msg) { r.Question[0].Name = "example.com." }, nil},
			{"FORMERR mismatch", func(r *Msg) { r.Rcode = RcodeFormatError; r.Question[0].Name = "other." }, ErrQuestion},
		} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				c, addr := clientMatchServer(t, network, func(w ResponseWriter, q *Msg) {
					r := new(Msg).SetReply(q)
					tc.change(r)
					if err := w.WriteMsg(r); err != nil {
						t.Error(err)
					}
				})
				q := new(Msg).SetQuestion("Example.COM.", TypeA)
				r, rtt, err := c.Exchange(q, addr)
				if err != tc.want || r == nil || r.Id != q.Id || rtt <= 0 {
					t.Fatalf("got %v, %v, %v, want %v", r, rtt, err, tc.want)
				}
			})
		}
	}
}

func TestClientEmptyQuestion(t *testing.T) {
	for _, tc := range []struct {
		rcode int
		want  error
	}{
		{RcodeSuccess, ErrQuestion}, {RcodeNameError, ErrQuestion}, {RcodeServerFailure, ErrQuestion},
		{RcodeFormatError, nil}, {RcodeNotImplemented, nil}, {RcodeRefused, nil},
		{RcodeBadVers, nil}, {RcodeNotAuth, nil}, {RcodeYXDomain, ErrQuestion},
	} {
		t.Run(RcodeToString[tc.rcode], func(t *testing.T) {
			q := new(Msg).SetQuestion("example.com.", TypeA)
			r := new(Msg).SetRcode(q, tc.rcode)
			r.Question = nil
			if tc.rcode == RcodeBadVers {
				q.SetEdns0(1232, false)
				r.SetEdns0(1232, false)
			}
			conn := &Conn{Conn: &replyPackets{packets: [][]byte{packRequest(t, r)}}}
			got, _, err := new(Client).ExchangeWithConn(q, conn)
			if err != tc.want || got == nil || got.Rcode != tc.rcode {
				t.Fatalf("got %v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

func TestClientQuestionForms(t *testing.T) {
	for _, q := range []*Msg{
		new(Msg).SetQuestion(`\069xample.com.`, TypeA),
		new(Msg).SetQuestion(`a\046b.example.`, TypeA),
		new(Msg),
		new(Msg).SetUpdate("example.com."),
	} {
		r := new(Msg).SetReply(q)
		if q.Opcode == OpcodeUpdate {
			r.Question = nil
		}
		conn := &Conn{Conn: &replyPackets{packets: [][]byte{packRequest(t, r)}}}
		if _, _, err := new(Client).ExchangeWithConn(q, conn); err != nil {
			t.Errorf("query %v: %v", q, err)
		}
	}
}

func TestClientQuestionlessData(t *testing.T) {
	q := new(Msg).SetQuestion("example.com.", TypeA)
	data := []RR{&A{Hdr: RR_Header{Name: "example.com.", Rrtype: TypeA, Class: ClassINET}, A: net.IPv4(192, 0, 2, 1)}}
	duplicateOPT := new(Msg).SetEdns0(1232, false).SetEdns0(1232, false)
	for _, r := range []*Msg{{Answer: data}, {Ns: data}, {Extra: data}, duplicateOPT} {
		r.Id, r.Response, r.Rcode = q.Id, true, RcodeRefused
		conn := &Conn{Conn: &replyPackets{packets: [][]byte{packRequest(t, r)}}}
		if got, _, err := new(Client).ExchangeWithConn(q, conn); err != ErrQuestion {
			t.Errorf("got %v, %v, want ErrQuestion", got, err)
		}
	}
}

func TestClientSignedUDPStrays(t *testing.T) {
	addr := runTsigServer(t, "udp", func(w ResponseWriter, q *Msg) {
		old := new(Msg).SetReply(q)
		old.Id++
		wire, err := old.Pack()
		if err != nil {
			t.Error(err)
			return
		}
		query := new(Msg).SetQuestion("example.", TypeA)
		query.Id = q.Id
		for _, packet := range [][]byte{wire[:3], wire[:13]} {
			if _, err := w.Write(packet); err != nil {
				t.Error(err)
				return
			}
		}
		if err := w.WriteMsg(query); err != nil {
			t.Error(err)
			return
		}
		if err := w.WriteMsg(signedReply(q)); err != nil {
			t.Error(err)
		}
	})
	q := new(Msg).SetQuestion("example.", TypeA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
	c := &Client{TsigSecret: tsigSecret}
	if r, _, err := c.Exchange(q, addr); err != nil || r == nil || !r.Response || r.IsTsig() == nil {
		t.Fatalf("got %v, %v, want the signed reply", r, err)
	}
}

func TestClientSignedWrongQuestion(t *testing.T) {
	addr := runTsigServer(t, "udp", func(w ResponseWriter, q *Msg) {
		r := signedReply(q)
		r.Question[0].Name = "other.example."
		if err := w.WriteMsg(r); err != nil {
			t.Error(err)
		}
	})
	q := new(Msg).SetQuestion("example.", TypeA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
	c := &Client{TsigSecret: tsigSecret}
	if r, _, err := c.Exchange(q, addr); err != ErrQuestion || r == nil || r.IsTsig() == nil {
		t.Fatalf("got %v, %v, want signed reply with ErrQuestion", r, err)
	}
}

func TestClientStreamQuery(t *testing.T) {
	for _, network := range []string{"tcp", "tcp-tls"} {
		t.Run(network, func(t *testing.T) {
			c, addr := clientMatchServer(t, network, func(w ResponseWriter, q *Msg) {
				if err := w.WriteMsg(q); err != nil {
					t.Error(err)
				}
			})
			if _, _, err := c.Exchange(new(Msg).SetQuestion("example.", TypeA), addr); err == nil {
				t.Fatal("accepted a query as a response")
			}
		})
	}
}

func TestClientCancel(t *testing.T) {
	for _, network := range []string{"udp", "tcp", "tcp-tls"} {
		for _, method := range []string{"ExchangeContext", "ExchangeWithConnContext"} {
			t.Run(network+"/"+method, func(t *testing.T) {
				received := make(chan struct{})
				c, addr := clientMatchServer(t, network, func(w ResponseWriter, q *Msg) {
					if q.Question[0].Qtype == TypeA {
						close(received)
						return
					}
					if err := w.WriteMsg(new(Msg).SetReply(q)); err != nil {
						t.Error(err)
					}
				})
				var conn *Conn
				var err error
				if method == "ExchangeWithConnContext" {
					conn, err = c.Dial(addr)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = conn.Close() }()
				}

				q := new(Msg).SetQuestion("example.", TypeA)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				start := time.Now()
				timer := time.AfterFunc(50*time.Millisecond, cancel)
				defer timer.Stop()
				if conn == nil {
					_, _, err = c.ExchangeContext(ctx, q, addr)
				} else {
					_, _, err = c.ExchangeWithConnContext(ctx, q, conn)
				}
				elapsed := time.Since(start)
				t.Logf("returned in %v", elapsed)
				select {
				case <-received:
				default:
					t.Fatal("canceled before reaching the server")
				}
				if !errors.Is(err, context.Canceled) || elapsed >= 150*time.Millisecond {
					t.Fatalf("got %v after %v, want context.Canceled within 150ms", err, elapsed)
				}
				if conn != nil {
					// Raw I/O does not replace the exchange's deadlines.
					q.SetQuestion("example.", TypeAAAA)
					if err := conn.WriteMsg(q); err != nil {
						t.Fatalf("write after cancellation: %v", err)
					}
					if got, err := conn.ReadMsg(); err != nil || got.Id != q.Id {
						t.Fatalf("read after cancellation: %v, %v", got, err)
					}
				}
			})
		}
	}
	if err := goroutineLeaked(); err != nil {
		t.Error(err)
	}
}

// A net.Pipe with no reader blocks in Write until the deadline expires.
type cancelWriteConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c cancelWriteConn) Write(p []byte) (int, error) {
	c.cancel()
	return c.Conn.Write(p)
}

func TestClientCancelWrite(t *testing.T) {
	left, right := net.Pipe()
	defer func() { _ = left.Close(); _ = right.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &Conn{Conn: cancelWriteConn{left, cancel}}
	start := time.Now()
	_, _, err := new(Client).ExchangeWithConnContext(ctx, new(Msg).SetQuestion("example.", TypeA), conn)
	if !errors.Is(err, context.Canceled) || time.Since(start) >= 150*time.Millisecond {
		t.Fatalf("blocked write: got %v after %v", err, time.Since(start))
	}
}

func TestClientAlreadyCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	q := new(Msg).SetQuestion("example.", TypeA)
	conn := &Conn{Conn: &replyPackets{packets: [][]byte{packRequest(t, new(Msg).SetReply(q))}}}
	if _, _, err := new(Client).ExchangeWithConnContext(ctx, q, conn); err != context.Canceled {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestClientContextDeadline(t *testing.T) {
	c, addr := clientMatchServer(t, "udp", func(ResponseWriter, *Msg) {})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	q := new(Msg).SetQuestion("example.", TypeA)
	if _, _, err := c.ExchangeContext(ctx, q, addr); err != context.DeadlineExceeded {
		t.Fatalf("got %v, want context.DeadlineExceeded", err)
	}
}

func FuzzClientUDPReplies(f *testing.F) {
	q := new(Msg).SetQuestion("example.com.", TypeA)
	q.Id = 0x1234
	r := new(Msg).SetReply(q)
	good := packRequest(f, r)
	f.Add(good)
	f.Add(good[:3])
	f.Add(good[:13])
	f.Add(packRequest(f, q))
	r.Question[0].Name = "other.com."
	f.Add(packRequest(f, r))
	r.Question = nil
	f.Add(packRequest(f, r))
	r.Rcode = RcodeRefused
	f.Add(packRequest(f, r))

	f.Fuzz(func(t *testing.T, packet []byte) {
		conn := &Conn{Conn: &replyPackets{packets: [][]byte{packet, good}}}
		got, _, err := new(Client).ExchangeWithConn(q, conn)
		if len(packet) < 12 || packet[0] != 0x12 || packet[1] != 0x34 || packet[2]&0x80 == 0 {
			if err != nil || got == nil || got.Rcode != RcodeSuccess {
				t.Fatalf("stray prevented delivery of valid reply: %v, %v", got, err)
			}
		}
		if err != nil {
			return
		}
		if got == nil || !got.Response || got.Id != q.Id {
			t.Fatalf("accepted non-response or wrong ID: %v", got)
		}
		if len(got.Question) == 0 {
			switch got.Rcode {
			case RcodeFormatError, RcodeNotImplemented, RcodeRefused, RcodeBadVers, RcodeNotAuth:
				return
			}
		}
		if len(got.Question) != 1 || CanonicalName(got.Question[0].Name) != "example.com." ||
			got.Question[0].Qtype != TypeA || got.Question[0].Qclass != ClassINET {
			t.Fatalf("accepted wrong question: %v", got)
		}
	})
}

// lateCancelConn cancels as the reply arrives and delays the resulting
// SetDeadline, so it lands late unless the exchange waits for it.
type lateCancelConn struct {
	*replyPackets
	cancel  context.CancelFunc
	expired atomic.Bool
}

func (c *lateCancelConn) Read(p []byte) (int, error) {
	c.cancel()
	time.Sleep(5 * time.Millisecond)
	return c.replyPackets.Read(p)
}

func (c *lateCancelConn) SetDeadline(t time.Time) error {
	if !t.IsZero() {
		time.Sleep(20 * time.Millisecond)
	}
	c.expired.Store(!t.IsZero())
	return nil
}

func TestClientLateCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := new(Msg).SetQuestion("example.", TypeA)
	reply := &replyPackets{packets: [][]byte{packRequest(t, new(Msg).SetReply(q))}}
	conn := &lateCancelConn{replyPackets: reply, cancel: cancel}
	if _, _, err := new(Client).ExchangeWithConnContext(ctx, q, &Conn{Conn: conn}); err != nil {
		t.Fatalf("canceled after the reply arrived: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if conn.expired.Load() {
		t.Fatal("connection handed back with an expired deadline")
	}
}

// expiredContext has passed its deadline, but its timer has not fired yet.
type expiredContext struct{ context.Context }

func (expiredContext) Deadline() (time.Time, bool) { return time.Unix(1, 0), true }

func TestClientDialDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, network := range []string{"udp", "tcp", "tcp-tls"} {
		c := &Client{Net: network}
		q := new(Msg).SetQuestion("example.", TypeA)
		if _, _, err := c.ExchangeContext(expiredContext{ctx}, q, "127.0.0.1:53"); err != context.DeadlineExceeded {
			t.Errorf("%s: got %v, want context.DeadlineExceeded", network, err)
		}
	}
}

func TestExchangeConnMatch(t *testing.T) {
	for _, change := range []func(*Msg){
		func(r *Msg) { r.Response = false },
		func(r *Msg) { r.Question[0].Name = "other." },
	} {
		q := new(Msg).SetQuestion("example.", TypeA)
		r := new(Msg).SetReply(q)
		change(r)
		if got, err := ExchangeConn(&replyPackets{packets: [][]byte{packRequest(t, r)}}, q); err == nil {
			t.Errorf("accepted %v", got)
		}
	}
}
