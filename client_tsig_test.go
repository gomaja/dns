package dns

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"
)

// Capture the DNS payload before the server strips TSIG during verification.
type tsigCaptureReader struct {
	Reader
	t *testing.T
}

func (r tsigCaptureReader) check(network string, wire []byte) {
	var q Msg
	if err := q.Unpack(wire); err != nil {
		r.t.Errorf("%s unpack: %v", network, err)
		return
	}
	ts := q.IsTsig()
	if ts == nil || ts.Hdr.Name != "axfr." || ts.Algorithm != HmacSHA256 {
		r.t.Errorf("%s query missing expected TSIG: %v", network, ts)
		return
	}
	if err := TsigVerify(bytes.Clone(wire), tsigSecret["axfr."], "", false); err != nil {
		r.t.Errorf("%s request MAC: %v", network, err)
		return
	}
	r.t.Logf("%s query: %d bytes, %s %s, verified %d-byte MAC", network, len(wire), ts.Hdr.Name, ts.Algorithm, ts.MACSize)
}

func (r tsigCaptureReader) ReadUDP(c *net.UDPConn, timeout time.Duration) ([]byte, *SessionUDP, error) {
	p, session, err := r.Reader.ReadUDP(c, timeout)
	if err == nil {
		r.check("udp", p)
	}
	return p, session, err
}

func (r tsigCaptureReader) ReadTCP(c net.Conn, timeout time.Duration) ([]byte, error) {
	p, err := r.Reader.ReadTCP(c, timeout)
	if err == nil {
		r.check("tcp", p)
	}
	return p, err
}

func runTsigServer(t *testing.T, network string, handler HandlerFunc, opts ...func(*Server)) string {
	t.Helper()
	run := RunLocalTCPServer
	if network == "udp" {
		run = RunLocalUDPServer
	}
	s, addr, _, err := run("127.0.0.1:0", append(opts, func(s *Server) {
		s.TsigSecret = tsigSecret
		s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
			if q.IsTsig() == nil || w.TsigStatus() != nil {
				t.Errorf("%s %s: missing or invalid request TSIG: %v", network, Type(q.Question[0].Qtype), w.TsigStatus())
				_ = w.WriteMsg(new(Msg).SetRcode(q, RcodeNotAuth))
				return
			}
			handler(w, q)
		})
	})...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown() })
	return addr
}

func TestClientTsigResponse(t *testing.T) {
	keys := map[string]string{"axfr.": tsigSecret["axfr."], "other.": testSecret}
	for _, tc := range []struct {
		name, key, algorithm string
		rcode                int
		tsigError            uint16
		omitRequestMAC       bool
		want                 error
	}{
		{"unsigned", "", "", RcodeSuccess, 0, false, ErrNoSig},
		{"unsigned FORMERR", "", "", RcodeFormatError, 0, false, ErrNoSig},
		{"unsigned NOTAUTH", "", "", RcodeNotAuth, 0, false, ErrNoSig},
		{"BADKEY", "axfr.", HmacSHA256, RcodeNotAuth, RcodeBadKey, false, ErrAuth},
		{"BADSIG", "axfr.", HmacSHA256, RcodeNotAuth, RcodeBadSig, false, ErrAuth},
		{"signed BADTRUNC", "axfr.", HmacSHA256, RcodeNotAuth, RcodeBadTrunc, false, ErrTsigTrunc},
		{"unsigned BADTRUNC", "axfr.", HmacSHA256, RcodeNotAuth, RcodeBadTrunc, true, ErrAuth},
		{"different configured key", "other.", HmacSHA256, RcodeSuccess, 0, false, ErrKey},
		{"different algorithm", "axfr.", HmacSHA512, RcodeSuccess, 0, false, ErrKeyAlg},
		{"missing request MAC", "axfr.", HmacSHA256, RcodeSuccess, 0, true, ErrSig},
		{"valid", "axfr.", HmacSHA256, RcodeSuccess, 0, false, nil},
		{"mixed case", "AxFr.", "HMAC-SHA256.", RcodeSuccess, 0, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := runTsigServer(t, "udp", func(w ResponseWriter, q *Msg) {
				r := new(Msg).SetRcode(q, tc.rcode)
				if tc.key == "" {
					if err := w.WriteMsg(r); err != nil {
						t.Error(err)
					}
					return
				}
				r.SetTsig(tc.key, tc.algorithm, 300, time.Now().Unix())
				r.IsTsig().Error = tc.tsigError
				if tc.tsigError == RcodeBadTrunc && tc.omitRequestMAC {
					wire, err := r.Pack()
					if err != nil {
						t.Error(err)
						return
					}
					if _, err := w.Write(wire); err != nil {
						t.Error(err)
					}
					return
				}
				mac := q.IsTsig().MAC
				if tc.omitRequestMAC {
					mac = ""
				}
				wire, _, err := TsigGenerate(r, keys[CanonicalName(tc.key)], mac, false)
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := w.Write(wire); err != nil {
					t.Error(err)
				}
			})
			c := &Client{TsigSecret: keys}
			q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
			if _, _, err := c.Exchange(q, addr); err != tc.want {
				t.Fatalf("Exchange: got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestClientTsigRetryTCP(t *testing.T) {
	q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
	for _, network := range []string{"udp", "tcp"} {
		addr := runTsigServer(t, network, func(w ResponseWriter, req *Msg) {
			r := new(Msg).SetReply(req).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
			r.Truncated = network == "udp"
			if err := w.WriteMsg(r); err != nil {
				t.Error(err)
			}
		}, func(s *Server) {
			s.DecorateReader = func(r Reader) Reader { return tsigCaptureReader{r, t} }
		})
		c := &Client{Net: network, TsigSecret: tsigSecret}
		r, _, err := c.Exchange(q, addr)
		if err != nil {
			t.Fatalf("%s exchange: %v", network, err)
		}
		if r.Rcode != RcodeSuccess || r.Truncated != (network == "udp") || r.IsTsig() == nil {
			t.Fatalf("unexpected %s response: %v", network, r)
		}
	}
}

func TestSetTsigReplacesExisting(t *testing.T) {
	m := newTsig(HmacSHA256)
	m.SetEdns0(1232, false)
	opt := m.IsEdns0()
	m.SetTsig("new.", HmacSHA512, 60, time.Now().Unix())
	if ts := m.IsTsig(); len(m.Extra) != 2 || m.Extra[0] != opt || ts == nil || ts.Hdr.Name != "new." || ts.Algorithm != HmacSHA512 {
		t.Fatalf("expected OPT followed by one replacement TSIG, got %v", m.Extra)
	}
}

func TestClientTsigReuseTCP(t *testing.T) {
	addr := runTsigServer(t, "tcp", func(w ResponseWriter, req *Msg) {
		r := new(Msg).SetReply(req).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
		r.Answer = []RR{xfrSoa}
		if err := w.WriteMsg(r); err != nil {
			t.Error(err)
		}
	})
	c := &Client{Net: "tcp", TsigSecret: tsigSecret}
	conn, err := c.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for i := 1; i <= 3; i++ {
		q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
		r, _, err := c.ExchangeWithConn(q, conn)
		if err != nil || r.Rcode != RcodeSuccess || r.IsTsig() == nil {
			t.Errorf("query %d: %v, response %v", i, err, r)
		}
	}

	// A direct Transfer.WriteMsg is also a new request on this connection.
	tr := &Transfer{Conn: conn, TsigSecret: tsigSecret}
	q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
	for i := 1; i <= 2; i++ {
		if err := tr.WriteMsg(q); err != nil {
			t.Fatal(err)
		}
		if r, err := tr.ReadMsg(); err != nil || r.Rcode != RcodeSuccess || r.IsTsig() == nil {
			t.Fatalf("transfer query %d: %v, response %v", i, err, r)
		}
	}
}

func TestTransferTsigAfterSOA(t *testing.T) {
	old := Copy(xfrSoa).(*SOA)
	old.Serial--
	for _, tc := range []struct {
		q       *Msg
		records []RR
	}{
		{new(Msg).SetAxfr("miek.nl."), xfrTestData},
		{new(Msg).SetIxfr("miek.nl.", old.Serial, old.Ns, old.Mbox), []RR{xfrSoa, old, xfrA, xfrSoa, xfrMX, xfrSoa}},
	} {
		t.Run(Type(tc.q.Question[0].Qtype).String(), func(t *testing.T) {
			addr := runTsigServer(t, "tcp", func(w ResponseWriter, req *Msg) {
				records := tc.records
				if req.Question[0].Qtype == TypeSOA {
					records = []RR{xfrSoa}
				}
				ch := make(chan *Envelope, len(records))
				for _, rr := range records {
					ch <- &Envelope{RR: []RR{rr}}
				}
				close(ch)
				if err := new(Transfer).Out(w, req, ch); err != nil {
					t.Error(err)
				}
			})
			c := &Client{Net: "tcp", TsigSecret: tsigSecret}
			conn, err := c.Dial(addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			soa := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
			if r, _, err := c.ExchangeWithConn(soa, conn); err != nil || r.IsTsig() == nil || r.Rcode != RcodeSuccess {
				t.Fatalf("SOA: %v, response %v", err, r)
			}
			tr := &Transfer{Conn: conn, TsigSecret: tsigSecret}
			tc.q.SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
			env, err := tr.In(tc.q, addr)
			if err != nil {
				t.Fatal(err)
			}
			if tc.q.IsTsig() == nil {
				t.Error("transfer stripped the query TSIG")
			}
			i := 0
			for e := range env {
				if e.Error != nil {
					t.Fatalf("message %d: %v", i+1, e.Error)
				}
				if i >= len(tc.records) || len(e.RR) != 1 || !IsDuplicate(e.RR[0], tc.records[i]) {
					t.Errorf("unexpected message %d: %v", i+1, e.RR)
				}
				i++
			}
			if i != len(tc.records) {
				t.Errorf("got %d transfer messages, want %d", i, len(tc.records))
			}
		})
	}
}

func TestClientTsigThenUnsigned(t *testing.T) {
	s, addr, _, err := RunLocalTCPServer("127.0.0.1:0", func(s *Server) {
		s.TsigSecret = tsigSecret
		s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
			r := new(Msg).SetReply(q)
			if q.IsTsig() != nil {
				if err := w.TsigStatus(); err != nil {
					t.Error(err)
				}
				r.SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
			}
			if err := w.WriteMsg(r); err != nil {
				t.Error(err)
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Shutdown() }()
	c := &Client{Net: "tcp", TsigSecret: tsigSecret}
	conn, err := c.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("AxFr.", "HMAC-SHA256.", 300, time.Now().Unix())
	if r, _, err := c.ExchangeWithConn(q, conn); err != nil || r.IsTsig() == nil {
		t.Fatalf("mixed-case request: %v, response %v", err, r)
	}
	q = new(Msg).SetQuestion("miek.nl.", TypeSOA)
	if r, _, err := c.ExchangeWithConn(q, conn); err != nil || r.IsTsig() != nil {
		t.Fatalf("unsigned request: %v, response %v", err, r)
	}
}

func TestClientTsigWriteError(t *testing.T) {
	conn := &Conn{TsigSecret: tsigSecret}
	tr := &Transfer{Conn: conn, TsigSecret: tsigSecret}
	for _, write := range []func(*Msg) error{conn.WriteMsg, tr.WriteMsg} {
		q := newTsig(HmacSHA256)
		ts := q.IsTsig()
		if err := write(q); err != ErrSecret {
			t.Fatalf("got %v, want ErrSecret", err)
		}
		if q.IsTsig() != ts {
			t.Error("signing failure stripped the TSIG")
		}
	}
}

func TestClientTsigIgnoreOldUDPReply(t *testing.T) {
	addr := runTsigServer(t, "udp", func(w ResponseWriter, q *Msg) {
		old := new(Msg).SetReply(q)
		old.Id++
		if err := w.WriteMsg(old); err != nil {
			t.Error(err)
		}
		r := new(Msg).SetReply(q).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
		if err := w.WriteMsg(r); err != nil {
			t.Error(err)
		}
	})
	q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
	c := &Client{TsigSecret: tsigSecret}
	if r, _, err := c.Exchange(q, addr); err != nil || r.Id != q.Id {
		t.Fatalf("got %v, %v", r, err)
	}
}

func signedReply(req *Msg) *Msg {
	return new(Msg).SetReply(req).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
}

func TestTransferTsigSecondAnswerUnsigned(t *testing.T) {
	n := 0
	addr := runTsigServer(t, "tcp", func(w ResponseWriter, req *Msg) {
		if n++; n == 1 {
			_ = w.WriteMsg(signedReply(req))
			return
		}
		_ = w.WriteMsg(new(Msg).SetReply(req)) // no TSIG
	})
	conn, err := Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	tr := &Transfer{Conn: conn, TsigSecret: tsigSecret}
	for i, want := range []error{nil, ErrNoSig} {
		q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
		if err := tr.WriteMsg(q); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.ReadMsg(); err != want {
			t.Errorf("answer %d: got %v, want %v", i+1, err, want)
		}
	}
}

func TestTransferTsigKeyMismatchAndNoSecret(t *testing.T) {
	keys := map[string]string{"axfr.": tsigSecret["axfr."], "other.": testSecret}
	addr := runTsigServer(t, "tcp", func(w ResponseWriter, req *Msg) {
		r := new(Msg).SetReply(req).SetTsig("other.", HmacSHA256, 300, time.Now().Unix())
		wire, _, err := TsigGenerate(r, testSecret, req.IsTsig().MAC, false)
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := w.Write(wire); err != nil {
			t.Error(err)
		}
	})
	conn, err := Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	// A Transfer with no secret must refuse to send a TSIG-marked request.
	q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
	if err := (&Transfer{Conn: conn}).WriteMsg(q); err != ErrSecret {
		t.Fatalf("Transfer.WriteMsg without secret: got %v, want ErrSecret", err)
	}

	// A Transfer answer signed with a different configured key must return ErrKey.
	tr := &Transfer{Conn: conn, TsigSecret: keys}
	if err := tr.WriteMsg(q); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.ReadMsg(); err != ErrKey {
		t.Fatalf("Transfer.ReadMsg wrong key: got %v, want ErrKey", err)
	}
}

func TestClientTsigKeepsMessage(t *testing.T) {
	addr := runTsigServer(t, "udp", func(w ResponseWriter, req *Msg) { _ = w.WriteMsg(signedReply(req)) })
	c := &Client{TsigSecret: tsigSecret}
	q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("axfr.", HmacSHA256, 0, 0)
	stub := *q.IsTsig()
	if _, _, err := c.Exchange(q, addr); err != nil {
		t.Fatal(err)
	}
	if *q.IsTsig() != stub {
		t.Errorf("sending changed the stub: %v", q.IsTsig())
	}
	q.Id++ // RFC 8945 §5.4.2: retry with a new request ID
	if _, _, err := c.Exchange(q, addr); err != nil {
		t.Errorf("retry with a new ID: %v", err)
	}
}

func TestClientTsigConcurrentSameMessage(t *testing.T) {
	addr := runTsigServer(t, "udp", func(w ResponseWriter, req *Msg) { _ = w.WriteMsg(signedReply(req)) })
	c := &Client{TsigSecret: tsigSecret}
	q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := c.Exchange(q, addr); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent exchange failed: %v", err)
	}
}

func TestSetTsigSharedExtra(t *testing.T) {
	m := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("a.", HmacSHA256, 300, 1)
	other := *m
	other.SetTsig("b.", HmacSHA256, 300, 1)
	if got := m.IsTsig().Hdr.Name; got != "a." {
		t.Errorf("original is now signed with key %s", got)
	}
}

func TestTsigSecretLookupOriginalSpelling(t *testing.T) {
	mixed := map[string]string{"AxFr.": tsigSecret["axfr."]}
	s, addr, _, err := RunLocalUDPServer("127.0.0.1:0", func(s *Server) {
		s.TsigSecret = mixed
		s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
			if err := w.TsigStatus(); err != nil {
				t.Error(err)
			}
			_ = w.WriteMsg(new(Msg).SetReply(q).SetTsig("AxFr.", HmacSHA256, 300, time.Now().Unix()))
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Shutdown() }()
	c := &Client{TsigSecret: mixed}
	q := new(Msg).SetQuestion("miek.nl.", TypeSOA).SetTsig("AxFr.", HmacSHA256, 300, time.Now().Unix())
	if _, _, err := c.Exchange(q, addr); err != nil {
		t.Fatalf("mixed-case map key exchange: %v", err)
	}
}
