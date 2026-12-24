package dns

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

var (
	tsigSecret  = map[string]string{"axfr.": "so6ZGir4GPAqINNh9U5c3A=="}
	xfrSoa      = testRR(`miek.nl.	0	IN	SOA	linode.atoom.net. miek.miek.nl. 2009032802 21600 7200 604800 3600`)
	xfrA        = testRR(`x.miek.nl.	1792	IN	A	10.0.0.1`)
	xfrMX       = testRR(`miek.nl.	1800	IN	MX	1	x.miek.nl.`)
	xfrTestData = []RR{xfrSoa, xfrA, xfrMX, xfrSoa}
)

func InvalidXfrServer(w ResponseWriter, req *Msg) {
	ch := make(chan *Envelope)
	tr := new(Transfer)

	go tr.Out(w, req, ch)
	ch <- &Envelope{RR: []RR{}}
	close(ch)
	w.Hijack()
}

func SingleEnvelopeXfrServer(w ResponseWriter, req *Msg) {
	ch := make(chan *Envelope)
	tr := new(Transfer)

	go tr.Out(w, req, ch)
	ch <- &Envelope{RR: xfrTestData}
	close(ch)
	w.Hijack()
}

func MultipleEnvelopeXfrServer(w ResponseWriter, req *Msg) {
	ch := make(chan *Envelope)
	tr := new(Transfer)

	go tr.Out(w, req, ch)

	for _, rr := range xfrTestData {
		ch <- &Envelope{RR: []RR{rr}}
	}
	close(ch)
	w.Hijack()
}

func TestInvalidXfr(t *testing.T) {
	HandleFunc("miek.nl.", InvalidXfrServer)
	defer HandleRemove("miek.nl.")

	s, addrstr, _, err := RunLocalTCPServer(":0")
	if err != nil {
		t.Fatalf("unable to run test server: %s", err)
	}
	defer s.Shutdown()

	tr := new(Transfer)
	m := new(Msg)
	m.SetAxfr("miek.nl.")

	c, err := tr.In(m, addrstr)
	if err != nil {
		t.Fatal("failed to zone transfer in", err)
	}

	for msg := range c {
		if msg.Error == nil {
			t.Fatal("failed to catch 'no SOA' error")
		}
	}
}

func TestSingleEnvelopeXfr(t *testing.T) {
	HandleFunc("miek.nl.", SingleEnvelopeXfrServer)
	defer HandleRemove("miek.nl.")

	s, addrstr, _, err := RunLocalTCPServer(":0", func(srv *Server) {
		srv.TsigSecret = tsigSecret
	})
	if err != nil {
		t.Fatalf("unable to run test server: %s", err)
	}
	defer s.Shutdown()

	axfrTestingSuite(t, addrstr)
}

func TestSingleEnvelopeXfrTLS(t *testing.T) {
	HandleFunc("miek.nl.", SingleEnvelopeXfrServer)
	defer HandleRemove("miek.nl.")

	cert, err := tls.X509KeyPair(CertPEMBlock, KeyPEMBlock)
	if err != nil {
		t.Fatalf("unable to build certificate: %v", err)
	}

	tlsConfig := tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"dot"},
	}
	s, addrstr, _, err := RunLocalTLSServer(":0", &tlsConfig)
	if err != nil {
		t.Fatalf("unable to run test server: %s", err)
	}
	defer s.Shutdown()

	axfrTestingSuiteTLS(t, addrstr)
}

func TestMultiEnvelopeXfr(t *testing.T) {
	HandleFunc("miek.nl.", MultipleEnvelopeXfrServer)
	defer HandleRemove("miek.nl.")

	s, addrstr, _, err := RunLocalTCPServer(":0", func(srv *Server) {
		srv.TsigSecret = tsigSecret
	})
	if err != nil {
		t.Fatalf("unable to run test server: %s", err)
	}
	defer s.Shutdown()

	axfrTestingSuite(t, addrstr)
}

func axfrTestingSuite(t *testing.T, addrstr string) {
	tr := new(Transfer)
	m := new(Msg)
	m.SetAxfr("miek.nl.")

	c, err := tr.In(m, addrstr)
	if err != nil {
		t.Fatal("failed to zone transfer in", err)
	}

	var records []RR
	for msg := range c {
		if msg.Error != nil {
			t.Fatal(msg.Error)
		}
		records = append(records, msg.RR...)
	}

	if len(records) != len(xfrTestData) {
		t.Fatalf("bad axfr: expected %v, got %v", records, xfrTestData)
	}

	for i, rr := range records {
		if !IsDuplicate(rr, xfrTestData[i]) {
			t.Fatalf("bad axfr: expected %v, got %v", records, xfrTestData)
		}
	}
}

func axfrTestingSuiteTLS(t *testing.T, addrstr string) {
	tr := new(Transfer)
	m := new(Msg)
	m.SetAxfr("miek.nl.")

	tr.TLS = &tls.Config{
		InsecureSkipVerify: true,
	}
	c, err := tr.In(m, addrstr)
	if err != nil {
		t.Fatal("failed to zone transfer in", err)
	}

	var records []RR
	for msg := range c {
		if msg.Error != nil {
			t.Fatal(msg.Error)
		}
		records = append(records, msg.RR...)
	}

	if len(records) != len(xfrTestData) {
		t.Fatalf("bad axfr: expected %v, got %v", records, xfrTestData)
	}

	for i, rr := range records {
		if !IsDuplicate(rr, xfrTestData[i]) {
			t.Fatalf("bad axfr: expected %v, got %v", records, xfrTestData)
		}
	}
}

func axfrTestingSuiteWithCustomTsig(t *testing.T, addrstr string, provider TsigProvider) {
	tr := new(Transfer)
	m := new(Msg)
	var err error
	tr.Conn, err = Dial("tcp", addrstr)
	if err != nil {
		t.Fatal("failed to dial", err)
	}
	tr.TsigProvider = provider
	m.SetAxfr("miek.nl.")
	m.SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())

	c, err := tr.In(m, addrstr)
	if err != nil {
		t.Fatal("failed to zone transfer in", err)
	}

	var records []RR
	for msg := range c {
		if msg.Error != nil {
			t.Fatal(msg.Error)
		}
		records = append(records, msg.RR...)
	}

	if len(records) != len(xfrTestData) {
		t.Fatalf("bad axfr: expected %v, got %v", records, xfrTestData)
	}

	for i, rr := range records {
		if !IsDuplicate(rr, xfrTestData[i]) {
			t.Errorf("bad axfr: expected %v, got %v", records, xfrTestData)
		}
	}
}

func axfrTestingSuiteWithMsgNotSigned(t *testing.T, addrstr string, provider TsigProvider) {
	tr := new(Transfer)
	m := new(Msg)
	var err error
	tr.Conn, err = Dial("tcp", addrstr)
	if err != nil {
		t.Fatal("failed to dial", err)
	}
	tr.TsigProvider = provider
	m.SetAxfr("miek.nl.")

	c, err := tr.In(m, addrstr)
	if err != nil {
		t.Fatal("failed to zone transfer in", err)
	}

	for msg := range c {
		if !errors.Is(msg.Error, ErrNoSig) {
			t.Fatal("expecting ErrNoSig error")
		}
	}
}

func TestCustomTsigProvider(t *testing.T) {
	HandleFunc("miek.nl.", SingleEnvelopeXfrServer)
	defer HandleRemove("miek.nl.")

	s, addrstr, _, err := RunLocalTCPServer(":0", func(srv *Server) {
		srv.TsigProvider = tsigSecretProvider(tsigSecret)
	})
	if err != nil {
		t.Fatalf("unable to run test server: %s", err)
	}
	defer s.Shutdown()

	axfrTestingSuiteWithCustomTsig(t, addrstr, tsigSecretProvider(tsigSecret))
}

func TestTSIGNotSigned(t *testing.T) {
	HandleFunc("miek.nl.", SingleEnvelopeXfrServer)
	defer HandleRemove("miek.nl.")

	s, addrstr, _, err := RunLocalTCPServer(":0")
	if err != nil {
		t.Fatalf("unable to run test server: %s", err)
	}
	defer s.Shutdown()

	axfrTestingSuiteWithMsgNotSigned(t, addrstr, tsigSecretProvider(tsigSecret))
}

func TestMultiEnvelopeXfrSubsequentRcodeError(t *testing.T) {
	cases := []struct {
		name      string
		secondAns []RR
		rcode     int
	}{
		{
			name:      "servfail_with_closing_soa",
			secondAns: []RR{xfrA, xfrSoa},
			rcode:     RcodeServerFailure,
		},
		{
			name:      "servfail_mid_transfer_without_soa",
			secondAns: []RR{xfrA},
			rcode:     RcodeServerFailure,
		},
		{
			name:      "refused_empty_answer",
			secondAns: nil,
			rcode:     RcodeRefused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			HandleFunc("miek.nl.", func(w ResponseWriter, req *Msg) {
				defer func() { _ = w.Close() }()

				first := new(Msg)
				first.SetReply(req)
				first.Authoritative = true
				first.Answer = []RR{xfrSoa}
				if err := w.WriteMsg(first); err != nil {
					return
				}

				second := new(Msg)
				second.SetReply(req)
				second.Authoritative = true
				second.Rcode = tc.rcode
				second.Answer = tc.secondAns
				_ = w.WriteMsg(second)
			})
			defer HandleRemove("miek.nl.")

			s, addrstr, _, err := RunLocalTCPServer(":0")
			if err != nil {
				t.Fatalf("unable to run test server: %s", err)
			}
			defer func() { _ = s.Shutdown() }()

			tr := new(Transfer)
			m := new(Msg)
			m.SetAxfr("miek.nl.")

			c, err := tr.In(m, addrstr)
			if err != nil {
				t.Fatalf("failed to start zone transfer: %v", err)
			}

			var sawErr error
			var envelopes int
			for env := range c {
				envelopes++
				if env.Error != nil {
					sawErr = env.Error
				}
			}
			if envelopes != 2 {
				t.Fatalf("expected 2 envelopes (initial SOA + error), got %d", envelopes)
			}
			if sawErr == nil {
				t.Fatalf("expected AXFR error for subsequent message rcode %d, got nil after %d envelopes", tc.rcode, envelopes)
			}
			want := "dns: " + fmt.Sprintf(errXFR, tc.rcode)
			if got := sawErr.Error(); got != want {
				t.Fatalf("unexpected error %q, want %q", got, want)
			}
		})
	}
}

func TestTransferOutPeerReset(t *testing.T) {
	stop := make(chan struct{})
	done := make(chan struct{})
	result := make(chan error, 1)
	srv, addr, _, err := RunLocalTCPServer("127.0.0.1:0", func(s *Server) {
		s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
			ch := make(chan *Envelope)
			go func() {
				defer close(done)
				defer close(ch)
				ch <- &Envelope{RR: []RR{xfrSoa}}
				// Wait until the peer reset reaches this socket so the next write fails.
				_, _ = w.(*response).tcp.Read(make([]byte, 1))
				for range 100 {
					select {
					case ch <- &Envelope{RR: []RR{xfrA}}:
					case <-stop:
						return
					}
				}
			}()
			result <- new(Transfer).Out(w, q, ch)
			<-done // Shutdown waits for the handler, which waits for its producer.
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(stop)
		_ = srv.Shutdown()
	}()

	c, err := Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteMsg(new(Msg).SetAxfr("miek.nl.")); err != nil {
		t.Fatal(err)
	}
	if first, err := c.ReadMsg(); err != nil || !isSOAFirst(first) {
		t.Fatalf("reading opening SOA: %v", err)
	}
	if err := c.Conn.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("Out succeeded after TCP reset")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Out blocked after TCP reset")
	}
	shutdown := make(chan error, 1)
	go func() { shutdown <- srv.Shutdown() }()
	select {
	case err := <-shutdown:
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		default:
			t.Fatal("producer still running")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("producer blocked after TCP reset, preventing Shutdown")
	}
}

// xfrTXT constructs a single RR with exactly n octets of TXT RDATA.
func xfrTXT(n int) *TXT {
	rr := &TXT{Hdr: RR_Header{Name: "miek.nl.", Rrtype: TypeTXT, Class: ClassINET}}
	for n > 0 {
		size := min(n, 256)
		rr.Txt = append(rr.Txt, strings.Repeat("x", size-1))
		n -= size
	}
	return rr
}

func TestTransferOutAbort(t *testing.T) {
	producerErr := errors.New("failed to read zone")
	q := new(Msg).SetAxfr("miek.nl.")
	signed := q.Copy().SetEdns0(1232, false).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
	for _, tc := range []struct {
		name string
		q    *Msg
		env  *Envelope
	}{
		{"oversize", q, &Envelope{RR: []RR{xfrTXT(65500)}}},
		{"signed_one_byte_over", signed, &Envelope{RR: []RR{xfrTXT(65404)}}},
		{"producer_error", q, &Envelope{Error: producerErr}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wire bytes.Buffer
			ch := make(chan *Envelope)
			result := make(chan error, 1)
			go func() {
				result <- new(Transfer).Out(&response{writer: &wire}, tc.q, ch)
			}()
			ch <- tc.env
			// The producer must still be able to send, and then close.
			select {
			case ch <- &Envelope{RR: []RR{xfrSoa}}:
			case <-time.After(2 * time.Second):
				t.Fatal("Out did not drain the channel")
			}
			close(ch)
			select {
			case err := <-result:
				if err == nil || tc.env.Error != nil && !errors.Is(err, producerErr) {
					t.Fatalf("unexpected Out error: %v", err)
				}
				if wire.Len() != 0 {
					t.Fatalf("wrote %d bytes for invalid envelope", wire.Len())
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Out did not return after the channel was closed")
			}
		})
	}
}

func TestTransferOutAbandonedProducer(t *testing.T) {
	before := runtime.NumGoroutine()
	for range 200 {
		func() {
			ch, errCh := make(chan *Envelope), make(chan error, 1)
			go func() {
				errCh <- new(Transfer).Out(&response{closed: true}, new(Msg).SetAxfr("miek.nl."), ch)
			}()
			for range 50 {
				select {
				case ch <- &Envelope{RR: []RR{xfrSoa}}:
				case err := <-errCh:
					if err == nil {
						t.Fatal("expected Out error")
					}
					return
				}
			}
			close(ch)
			if err := <-errCh; err == nil {
				t.Fatal("expected Out error")
			}
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine()-before > 5 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine() - before; n > 5 {
		t.Fatalf("%d goroutines leaked", n)
	}
}

type xfrCapture struct {
	net.Conn
	wire []byte
}

func (c *xfrCapture) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.wire = append(c.wire, p[:n]...)
	return n, err
}

func TestTransferOutSplit(t *testing.T) {
	// A full frame contains 12 header, 13 question, 19 TXT header and
	// 11 OPT octets. The TSIG for axfr. adds 45 octets plus the MAC.
	for _, tc := range []struct {
		name    string
		algo    string
		ixfr    bool
		txtSize int
	}{
		{"AXFR", "", false, 65480},
		{"AXFR_SHA256", HmacSHA256, false, 65403},
		{"IXFR_SHA512", HmacSHA512, true, 65371},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := new(Msg).SetAxfr("miek.nl.")
			want := []RR{xfrSoa, xfrA}
			if tc.ixfr {
				old := *xfrSoa.(*SOA)
				old.Serial--
				q.SetIxfr(old.Hdr.Name, old.Serial, old.Ns, old.Mbox)
				want = []RR{xfrSoa, &old, xfrA, xfrSoa}
			}
			// Escapes expand the presentation form beyond 64 KiB, but
			// the record still fits on the wire.
			escaped := xfrTXT(50000)
			for i, txt := range escaped.Txt {
				escaped.Txt[i] = strings.Repeat(`\000`, len(txt))
			}
			want = append(want, xfrTXT(tc.txtSize), xfrMX, escaped, xfrSoa)
			q.SetEdns0(1232, true)
			if tc.ixfr {
				q.IsEdns0().SetUDPSize(0)
			}
			q.IsEdns0().Option = []EDNS0{&EDNS0_LOCAL{Code: 65001, Data: []byte{1, 2}}}
			if tc.algo != "" {
				q.SetTsig("axfr.", tc.algo, 300, time.Now().Unix())
			}

			var requestMAC string
			result := make(chan error, 1)
			srv, addr, _, err := RunLocalTCPServer("127.0.0.1:0", func(s *Server) {
				s.TsigSecret = tsigSecret
				s.Handler = HandlerFunc(func(w ResponseWriter, req *Msg) {
					defer func() { _ = w.Close() }()
					if ts := req.IsTsig(); ts != nil {
						requestMAC = ts.MAC
					}
					ch := make(chan *Envelope, 1)
					ch <- &Envelope{RR: want}
					close(ch)
					result <- new(Transfer).Out(w, req, ch)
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
			capture := &xfrCapture{Conn: c.Conn}
			c.Conn = capture
			tr := &Transfer{Conn: c}
			if tc.algo != "" {
				tr.TsigSecret = tsigSecret
			}
			ch, err := tr.In(q, addr)
			if err != nil {
				t.Fatal(err)
			}
			var got []RR
			for env := range ch {
				if env.Error != nil {
					t.Errorf("In: %v", env.Error)
				}
				got = append(got, env.RR...)
			}
			select {
			case err := <-result:
				if err != nil {
					t.Fatalf("Out: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no Out result")
			}
			if len(got) != len(want) {
				t.Fatalf("received %d records, want %d", len(got), len(want))
			}
			for i, rr := range got {
				if !IsDuplicate(rr, want[i]) || rr.Header().Ttl != want[i].Header().Ttl {
					t.Fatalf("record %d changed or out of order", i)
				}
			}
			checkXfrWire(t, capture.wire, q, requestMAC)
		})
	}
}

func checkXfrWire(t *testing.T, wire []byte, q *Msg, mac string) {
	t.Helper()
	var sizes []int
	for len(wire) > 0 {
		if len(wire) < 2 {
			t.Fatal("incomplete length prefix")
		}
		n := int(binary.BigEndian.Uint16(wire))
		if n > MaxMsgSize || n+2 > len(wire) {
			t.Fatalf("invalid TCP frame length %d", n)
		}
		packet := wire[2 : 2+n]
		wire = wire[2+n:]
		var m Msg
		if err := m.Unpack(packet); err != nil {
			t.Fatal(err)
		}
		if m.Id != q.Id || !m.Authoritative || m.Truncated || len(m.Answer) == 0 ||
			len(m.Question) != 1 || m.Question[0] != q.Question[0] {
			t.Fatalf("invalid transfer message %d", len(sizes))
		}
		opt := m.IsEdns0()
		if opt == nil || opt.Version() != 0 || !opt.Do() || opt.UDPSize() != max(q.IsEdns0().UDPSize(), 512) || len(opt.Option) != 0 {
			t.Fatalf("invalid response OPT: %v", opt)
		}
		if mac != "" {
			ts := m.IsTsig()
			if len(m.Extra) != 2 || ts == nil {
				t.Fatal("expected OPT followed by TSIG")
			}
			if err := TsigVerify(packet, tsigSecret["axfr."], mac, len(sizes) > 0); err != nil {
				t.Fatalf("message %d TSIG: %v", len(sizes), err)
			}
			mac = ts.MAC
		} else if len(m.Extra) != 1 {
			t.Fatal("expected only OPT")
		}
		sizes = append(sizes, n)
	}
	t.Logf("TCP DNS message sizes: %v", sizes)
	if len(sizes) < 3 || sizes[1] != MaxMsgSize {
		t.Fatal("expected a full-size middle message")
	}
}
