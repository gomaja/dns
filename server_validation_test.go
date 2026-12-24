package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func packRequest(t testing.TB, q *Msg) []byte {
	t.Helper()
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// Exercise the server's real response encoder, including extended RCODEs and TSIGs.
func rejectedRequest(t *testing.T, s *Server, wire []byte, action MsgAcceptAction, rcode int) (*Msg, []byte) {
	t.Helper()
	var out bytes.Buffer
	accepted, invalid := 0, 0
	s.MsgAcceptFunc = func(Header) MsgAcceptAction {
		if action == MsgAccept {
			accepted++
		}
		return action
	}
	s.MsgInvalidFunc = func(m []byte, err error) {
		invalid++
		if err == nil || !bytes.Equal(m, wire) {
			t.Errorf("invalid callback: message %x, error %v", m, err)
		}
	}
	s.Handler = HandlerFunc(func(ResponseWriter, *Msg) {
		t.Error("handler received rejected request")
	})
	s.serveDNS(bytes.Clone(wire), &response{writer: &out, tsigProvider: s.tsigProvider()})
	if accepted != invalid || (action == MsgAccept && accepted != 1) {
		t.Fatalf("accepted %d, invalid %d", accepted, invalid)
	}
	var reply Msg
	if err := reply.Unpack(out.Bytes()); err != nil {
		t.Fatalf("unpack response: %v", err)
	}
	if !reply.Response || reply.Id != binary.BigEndian.Uint16(wire) || reply.Rcode != rcode ||
		reply.Opcode != int(wire[2]>>3)&15 || len(reply.Answer)+len(reply.Ns) != 0 {
		t.Fatalf("want matching reply with rcode %d, got %v", rcode, &reply)
	}
	return &reply, out.Bytes()
}

func TestRequestSectionCounts(t *testing.T) {
	wire := packRequest(t, new(Msg).SetQuestion("example.", TypeA))
	for i, name := range []string{"question", "answer", "authority", "additional"} {
		t.Run(name, func(t *testing.T) {
			header := bytes.Clone(wire[:headerSize])
			header[5] = 0
			header[5+2*i] = 1
			if err := new(Msg).Unpack(header); err != nil {
				t.Fatalf("header-only message should still unpack: %v", err)
			}
			rejectedRequest(t, new(Server), header, MsgAccept, RcodeFormatError)
		})
	}
	for i, name := range []string{"short class", "missing class", "short type", "missing type", "short name"} {
		t.Run(name, func(t *testing.T) {
			rejectedRequest(t, new(Server), wire[:len(wire)-1-i], MsgAccept, RcodeFormatError)
		})
	}
	t.Run("extra question", func(t *testing.T) {
		q := new(Msg).SetQuestion("example.", TypeA)
		q.Question = append(q.Question, q.Question[0])
		rejectedRequest(t, new(Server), packRequest(t, q), MsgAccept, RcodeFormatError)
	})
}

func TestStripTsigRequiresSignature(t *testing.T) {
	q := new(Msg).SetQuestion("example.", TypeA).SetEdns0(1232, false)
	if _, _, err := stripTsig(packRequest(t, q)); !errors.Is(err, ErrNoSig) {
		t.Fatalf("OPT without a TSIG: got %v, want ErrNoSig", err)
	}
}

func TestRequestTSIGPosition(t *testing.T) {
	q := new(Msg).SetQuestion("example.", TypeA)
	q.SetTsig("low.", HmacSHA256, 300, time.Now().Unix())
	wire, _, err := TsigGenerate(q, testSecret, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := TsigVerify(bytes.Clone(wire), testSecret, "", false); err != nil {
		t.Fatalf("first signature must be valid: %v", err)
	}
	if err := q.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	low := q.IsTsig()
	admin := new(Msg).SetTsig("admin.", HmacSHA256, 300, time.Now().Unix()).IsTsig()
	opt := new(Msg).SetEdns0(1232, false).IsEdns0()
	for _, tc := range []struct {
		name              string
		answer, ns, extra []RR
	}{
		{"duplicate", nil, nil, []RR{low, admin}},
		{"before OPT", nil, nil, []RR{low, opt}},
		{"answer", []RR{low}, nil, nil},
		{"authority", nil, []RR{low}, nil},
		{"answer and final", []RR{admin}, nil, []RR{low}},
		{"authority and final", nil, []RR{admin}, []RR{low}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q.Answer, q.Ns, q.Extra = tc.answer, tc.ns, tc.extra
			raw := packRequest(t, q)
			for _, rcode := range []int{RcodeSuccess, RcodeNotAuth} {
				candidate := bytes.Clone(raw)
				candidate[3] = byte(rcode)
				if _, _, err := stripTsig(candidate); !errors.Is(err, errTsigPosition) {
					t.Errorf("stripTsig (rcode %d) did not report malformed TSIG placement: %v", rcode, err)
				}
			}
			s := &Server{TsigSecret: map[string]string{"low.": testSecret}}
			reply, _ := rejectedRequest(t, s, raw, MsgAccept, RcodeFormatError)
			if reply.IsTsig() != nil || (reply.IsEdns0() != nil) != (q.IsEdns0() != nil) {
				t.Errorf("unexpected response records: %v", reply.Extra)
			}
		})
	}
}

func TestRequestTSIGWithoutSecrets(t *testing.T) {
	q := new(Msg).SetQuestion("example.", TypeA)
	w := &response{writer: io.Discard}
	s := &Server{MsgAcceptFunc: DefaultMsgAcceptFunc}
	s.MsgInvalidFunc = func(_ []byte, err error) { t.Fatalf("unexpected invalid request: %v", err) }
	handled := 0
	s.Handler = HandlerFunc(func(w ResponseWriter, r *Msg) {
		handled++
		var want error
		if r.IsTsig() != nil {
			want = ErrSecret
		}
		if !errors.Is(w.TsigStatus(), want) {
			t.Errorf("TsigStatus = %v, want %v", w.TsigStatus(), want)
		}
	})
	unsigned := packRequest(t, q)
	q.SetTsig("admin.", HmacSHA256, 300, time.Now().Unix())
	s.serveDNS(packRequest(t, q), w)
	s.serveDNS(unsigned, w)
	if handled != 2 {
		t.Fatalf("handled %d requests, want 2", handled)
	}
}

func checkResponseOPT(t *testing.T, r *Msg, size uint16) {
	t.Helper()
	opt := r.IsEdns0()
	if opt == nil || opt.Hdr.Name != "." || opt.UDPSize() != size || opt.Version() != 0 ||
		!opt.Do() || len(opt.Option) != 0 || r.Extra[0] != opt {
		t.Fatalf("want a clean EDNS0 response advertising %d, got %v", size, r)
	}
}

func TestRequestOPTValidation(t *testing.T) {
	for _, defect := range []string{"duplicate", "answer", "authority", "owner"} {
		t.Run(defect, func(t *testing.T) {
			q := new(Msg).SetQuestion("example.", TypeA).SetEdns0(512, true)
			switch defect {
			case "duplicate":
				q.SetEdns0(1024, true)
			case "answer":
				q.Answer, q.Extra = q.Extra, nil
			case "authority":
				q.Ns, q.Extra = q.Extra, nil
			case "owner":
				q.IsEdns0().Hdr.Name = "example."
			}
			r, _ := rejectedRequest(t, new(Server), packRequest(t, q), MsgAccept, RcodeFormatError)
			if len(q.Extra) > 0 {
				checkResponseOPT(t, r, MinMsgSize)
				if len(r.Extra) != 1 || len(r.Question) != 1 || r.Question[0] != q.Question[0] {
					t.Fatalf("unexpected FORMERR: %v", r)
				}
			}
		})
	}
}

func TestRejectedRequestOpcodeAndOPT(t *testing.T) {
	q := new(Msg).SetNotify("example.").SetEdns0(512, true)
	q.Answer = []RR{&SOA{Hdr: RR_Header{Name: "example.", Rrtype: TypeSOA, Class: ClassINET, Ttl: 1},
		Ns: "ns.example.", Mbox: "hostmaster.example."}}
	q.Compress = true
	q.IsEdns0().Option = []EDNS0{&EDNS0_NSID{Code: EDNS0NSID}}
	wire := packRequest(t, q)
	for _, tc := range []struct {
		action MsgAcceptAction
		rcode  int
	}{
		{MsgReject, RcodeFormatError},
		{MsgRejectNotImplemented, RcodeNotImplemented},
	} {
		r, _ := rejectedRequest(t, new(Server), wire, tc.action, tc.rcode)
		checkResponseOPT(t, r, MinMsgSize)
	}
	// A later malformed RR must not hide an already decoded OPT.
	wire[11]++
	rejected, _ := rejectedRequest(t, new(Server), wire, MsgAccept, RcodeFormatError)
	checkResponseOPT(t, rejected, MinMsgSize)
}

func TestRejectedEDNS0UDPSize(t *testing.T) {
	q := new(Msg).SetQuestion("example.", TypeA).SetEdns0(512, true)
	for _, tc := range []struct {
		name string
		s    *Server
		want uint16
	}{
		{"default", new(Server), MinMsgSize},
		{"udp_size", &Server{UDPSize: 1232}, 1232},
		{"udp_size_capped", &Server{UDPSize: 65535}, DefaultMsgSize},
		{"explicit", &Server{UDPSize: 65535, EDNS0UDPSize: 1232}, 1232},
		{"floor", &Server{EDNS0UDPSize: 200}, MinMsgSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := rejectedRequest(t, tc.s, packRequest(t, q), MsgReject, RcodeFormatError)
			checkResponseOPT(t, r, tc.want)
			v1 := q.Copy()
			v1.IsEdns0().SetVersion(1)
			r, _ = rejectedRequest(t, tc.s, packRequest(t, v1), MsgAccept, RcodeBadVers)
			checkResponseOPT(t, r, tc.want)
		})
	}
}

func TestRequestBadVersion(t *testing.T) {
	q := new(Msg).SetQuestion("example.", TypeA).SetEdns0(512, true)
	q.IsEdns0().SetVersion(1)
	t.Run("unsigned", func(t *testing.T) {
		r, _ := rejectedRequest(t, new(Server), packRequest(t, q), MsgAccept, RcodeBadVers)
		checkResponseOPT(t, r, MinMsgSize)
		if len(r.Extra) != 1 {
			t.Fatalf("unexpected extra records: %v", r.Extra)
		}
	})
	q.SetTsig("low.", HmacSHA256, 300, time.Now().Unix())
	wire, mac, err := TsigGenerate(q, testSecret, "", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("signed", func(t *testing.T) {
		s := &Server{TsigSecret: map[string]string{"low.": testSecret}}
		r, raw := rejectedRequest(t, s, wire, MsgAccept, RcodeBadVers)
		checkResponseOPT(t, r, MinMsgSize)
		if len(r.Extra) != 2 || r.IsTsig() == nil || r.IsTsig().Hdr.Name != "low." {
			t.Fatalf("missing response TSIG: %v", r)
		}
		if err := TsigVerify(raw, testSecret, mac, false); err != nil {
			t.Fatalf("BADVERS signature: %v", err)
		}
	})
}

func TestBadVersionSlotBalance(t *testing.T) {
	q := new(Msg).SetQuestion("example.", TypeA).SetEdns0(512, false)
	q.IsEdns0().SetVersion(1)
	wire := packRequest(t, q)
	active, invalid, handled := 0, 0, 0
	s := &Server{
		MsgAcceptFunc:  func(Header) MsgAcceptAction { active++; return MsgAccept },
		MsgInvalidFunc: func([]byte, error) { active--; invalid++ },
		Handler:        HandlerFunc(func(ResponseWriter, *Msg) { active--; handled++ }),
	}
	var out bytes.Buffer
	for i := 1; i <= 700; i++ {
		out.Reset()
		s.serveDNS(wire, &response{writer: &out})
		if active != 0 || invalid != i || handled != 0 {
			t.Fatalf("after %d requests: active %d, invalid %d, handled %d", i, active, invalid, handled)
		}
		var r Msg
		if err := r.Unpack(out.Bytes()); err != nil || r.Rcode != RcodeBadVers {
			t.Fatalf("request %d: expected BADVERS, got %v (%v)", i, &r, err)
		}
	}
}

func TestZeroLengthTCPFrame(t *testing.T) {
	s, addr, _, err := RunLocalTCPServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Shutdown() }()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	writeTCPFrame(t, c, nil)
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected prompt EOF, got %v", err)
	}
}

func TestTruncatedUDPRequest(t *testing.T) {
	// One query fits exactly, one loses its last octet and one loses its
	// whole OPT, so that only ARCOUNT shows the cut.
	wire := packRequest(t, new(Msg).SetQuestion("example.", TypeA))
	longer := packRequest(t, new(Msg).SetQuestion("1example.", TypeA))
	edns := packRequest(t, new(Msg).SetQuestion("example.", TypeA).SetEdns0(512, true))
	for _, generic := range []bool{false, true} {
		start, name := RunLocalUDPServer, "UDP"
		if generic {
			start, name = RunLocalPacketConnServer, "PacketConn"
		}
		t.Run(name, func(t *testing.T) {
			var accepted, invalid, handled atomic.Int32
			s, addr, _, err := start("127.0.0.1:0", func(s *Server) {
				s.UDPSize = len(wire)
				s.MsgAcceptFunc = func(Header) MsgAcceptAction { accepted.Add(1); return MsgAccept }
				s.MsgInvalidFunc = func(m []byte, err error) {
					invalid.Add(1)
					if err == nil || len(m) != len(wire) {
						t.Errorf("truncated datagram: %x, error %v", m, err)
					}
				}
				s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
					handled.Add(1)
					if err := w.WriteMsg(new(Msg).SetReply(q)); err != nil {
						t.Error(err)
					}
				})
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Shutdown() }()
			c, err := net.DialTimeout("udp", addr, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			for _, q := range [][]byte{longer, edns, wire} {
				if _, err := c.Write(q); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 512)
				n, err := c.Read(buf)
				if err != nil {
					t.Fatal(err)
				}
				var r Msg
				if err := r.Unpack(buf[:n]); err != nil {
					t.Fatal(err)
				}
				want := RcodeFormatError
				if len(q) == len(wire) {
					want = RcodeSuccess
				}
				if !r.Response || r.Rcode != want || r.Id != binary.BigEndian.Uint16(q) {
					t.Errorf("%d octets: want rcode %d, got %v", len(q), want, &r)
				}
			}
			if accepted.Load() != 3 || invalid.Load() != 2 || handled.Load() != 1 {
				t.Errorf("accepted %d, invalid %d, handled %d", accepted.Load(), invalid.Load(), handled.Load())
			}
		})
	}
}

func FuzzServeDNSRequestValidation(f *testing.F) {
	q := new(Msg).SetQuestion("example.", TypeA)
	q.Id = 1
	wire := packRequest(f, q)
	f.Add(wire)
	f.Add(wire[:headerSize])
	f.Add(wire[:len(wire)-2])
	q.SetEdns0(1232, true)
	q.IsEdns0().SetVersion(1)
	f.Add(packRequest(f, q))
	q.SetTsig("low.", HmacSHA256, 300, 1)
	f.Add(packRequest(f, q))
	q.SetEdns0(512, false)
	f.Add(packRequest(f, q))
	f.Fuzz(func(t *testing.T, wire []byte) {
		accepted, handled, invalid := 0, 0, 0
		s := &Server{
			MsgAcceptFunc:  func(Header) MsgAcceptAction { accepted++; return MsgAccept },
			MsgInvalidFunc: func([]byte, error) { invalid++ },
			Handler:        HandlerFunc(func(ResponseWriter, *Msg) { handled++ }),
		}
		s.serveDNS(bytes.Clone(wire), &response{writer: io.Discard, tsigProvider: tsigHMACProvider(testSecret)})
		if len(wire) < headerSize {
			if accepted != 0 || invalid != 1 || handled != 0 {
				t.Fatal("short header must only invoke MsgInvalidFunc")
			}
		} else if accepted != 1 || accepted != handled+invalid {
			t.Fatalf("accepted %d, handled %d, invalid %d", accepted, handled, invalid)
		}
	})
}
