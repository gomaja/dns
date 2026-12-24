package dns

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func xfrSOA(serial uint32) *SOA {
	s := *xfrSoa.(*SOA)
	s.Serial = serial
	return &s
}

func xfrReply(q *Msg, records ...RR) *Msg {
	m := new(Msg).SetReply(q)
	m.Authoritative = true
	m.Answer = records
	return m
}

func packXfr(t testing.TB, m *Msg) []byte {
	t.Helper()
	p, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The peer consumes the real request and sends the scripted DNS frames.
// An early rejection may close the pipe before the last write.
func startXfr(t *testing.T, tr *Transfer, q *Msg, frames ...[]byte) chan *Envelope {
	t.Helper()
	client, server := net.Pipe()
	tr.Conn = &Conn{Conn: client}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = server.Close() }()
		peer := &Conn{Conn: server}
		if _, err := peer.ReadMsgHeader(nil); err != nil {
			t.Error(err)
			return
		}
		for _, frame := range frames {
			if _, err := peer.Write(frame); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = tr.Close()
		<-done
	})
	ch, err := tr.In(q, "")
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func collectXfr(t *testing.T, ch chan *Envelope) ([][]RR, error) {
	t.Helper()
	var got [][]RR
	var err error
	for e := range ch {
		if err != nil {
			t.Fatal("received another envelope after an error")
		}
		if e.Error != nil {
			if len(e.RR) != 0 {
				t.Errorf("error exposed %d records", len(e.RR))
			}
			err = e.Error
			continue
		}
		if len(e.RR) == 0 {
			t.Error("empty envelope")
		}
		got = append(got, e.RR)
	}
	return got, err
}

func TestXfrInSerial(t *testing.T) {
	for _, tc := range []struct {
		name          string
		local, remote uint32
		newer         bool
	}{
		{"wrap", 4294967290, 5, true},
		{"equal", 5, 5, false},
		{"older", 5, 4294967290, false},
		{"half", 5, 5 + 1<<31, false},
		{"below_half", 5, 4 + 1<<31, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, current := xfrSOA(tc.local), xfrSOA(tc.remote)
			q := new(Msg).SetIxfr("miek.nl.", old.Serial, old.Ns, old.Mbox)
			frames := [][]byte{packXfr(t, xfrReply(q, current))}
			if tc.newer {
				frames = append(frames, packXfr(t, xfrReply(q, old, xfrA, current)),
					packXfr(t, xfrReply(q, xfrMX, current)))
			}
			got, err := collectXfr(t, startXfr(t, new(Transfer), q, frames...))
			if err != nil || len(got) != len(frames) {
				t.Fatalf("got %d messages, %v, want %d", len(got), err, len(frames))
			}
		})
	}
}

func TestXfrInFraming(t *testing.T) {
	old, mid, current := xfrSOA(1), xfrSOA(2), xfrSOA(4)
	foreign, ttl, rdata, mixed := xfrSOA(4), xfrSOA(4), xfrSOA(4), xfrSOA(4)
	foreign.Hdr.Name = "other."
	ttl.Hdr.Ttl++
	rdata.Refresh++
	mixed.Hdr.Name = "Miek.NL."
	mixed.Ns = "LINODE.atoom.net."
	ax := new(Msg).SetAxfr("miek.nl.")
	ix := new(Msg).SetIxfr("miek.nl.", old.Serial, old.Ns, old.Mbox)
	for _, tc := range []struct {
		name    string
		q       *Msg
		answers [][]RR
		valid   bool
	}{
		{"axfr", ax, [][]RR{{current, xfrA}, {xfrMX, mixed}}, true},
		{"compressed", ax, [][]RR{{current, xfrMX, current}}, true},
		{"ixfr", ix, [][]RR{{current}, {old, xfrA, mid}, {xfrMX}, {mid, current}, {xfrA, mixed}}, true},
		{"ixfr_fallback", ix, [][]RR{{current}, {xfrA}, {mixed}}, true},
		{"ixfr_minimal_fallback", ix, [][]RR{{current, current}}, true},
		{"missing_open", ax, [][]RR{{xfrA, current}}, false},
		{"wrong_zone", ax, [][]RR{{foreign, xfrA, foreign}}, false},
		{"wrong_end", ax, [][]RR{{current}, {xfrA, mid}}, false},
		{"different_ttl", ax, [][]RR{{current, ttl}}, true},
		{"wrong_rdata", ax, [][]RR{{current, rdata}}, false},
		{"foreign", ax, [][]RR{{current}, {foreign}, {current}}, false},
		{"trailing", ax, [][]RR{{current, current, xfrA, current}}, false},
		{"empty", ax, [][]RR{{current}, {}, {}, {current}}, true},
		{"ixfr_empty", ix, [][]RR{{current}, {}, {old, current, current}}, true},
		{"opening_empty", ax, [][]RR{{}, {current, current}}, false},
		{"ixfr_wrong_old", ix, [][]RR{{current, mid, current, current}}, false},
		{"ixfr_discontinuity", ix, [][]RR{{current, old, mid, xfrSOA(3), current, current}}, false},
		{"ixfr_regression", ix, [][]RR{{current, old, mid, mid, old, old, current, current}}, false},
		{"ixfr_overshoot", ix, [][]RR{{current, old, xfrSOA(5), xfrSOA(5), current, current}}, false},
		{"ixfr_wrong_zone", ix, [][]RR{{current, old, foreign, current}}, false},
		{"ixfr_wrong_end", ix, [][]RR{{current, old, current, rdata}}, false},
		{"ixfr_no_close", ix, [][]RR{{current, old, current}}, false},
		{"ixfr_trailing", ix, [][]RR{{current, old, current, current, xfrMX}}, false},
		{"ixfr_extra_after_no_change", ix, [][]RR{{old, xfrA}}, false},
		{"ixfr_late_diff", ix, [][]RR{{current, xfrA, old, current, current}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var frames [][]byte
			for i, rrs := range tc.answers {
				m := xfrReply(tc.q, rrs...)
				m.Compress = true
				if i != 0 {
					m.Question = nil
				}
				frames = append(frames, packXfr(t, m))
			}
			got, err := collectXfr(t, startXfr(t, new(Transfer), tc.q, frames...))
			if !tc.valid {
				if err == nil {
					t.Fatalf("accepted malformed transfer (%d messages)", len(got))
				}
				return
			}
			var want [][]RR
			for _, rrs := range tc.answers {
				if len(rrs) != 0 {
					want = append(want, rrs)
				}
			}
			if err != nil || len(got) != len(want) {
				t.Fatalf("got %d messages, %v", len(got), err)
			}
			for i, rrs := range got {
				if !slices.EqualFunc(rrs, want[i], IsDuplicate) {
					t.Fatalf("answer %d: %v", i, rrs)
				}
			}
		})
	}
}

func TestXfrInHeaders(t *testing.T) {
	for _, q := range []*Msg{new(Msg).SetAxfr("miek.nl."), new(Msg).SetIxfr("miek.nl.", 1, ".", ".")} {
		for _, tc := range []struct {
			name   string
			change func(*Msg)
		}{
			{"query", func(m *Msg) { m.Response = false }},
			{"wrong_id", func(m *Msg) { m.Id++ }},
			{"opcode", func(m *Msg) { m.Opcode = OpcodeNotify }},
			{"tc", func(m *Msg) { m.Truncated = true }},
			{"different_question", func(m *Msg) { m.Question[0].Name = "other." }},
			{"duplicate_question", func(m *Msg) { m.Question = append(m.Question, m.Question[0]) }},
		} {
			t.Run(Type(q.Question[0].Qtype).String()+"/"+tc.name, func(t *testing.T) {
				for _, first := range []bool{true, false} {
					m := xfrReply(q, xfrA, xfrSoa)
					var frames [][]byte
					if first {
						m.Answer = append([]RR{xfrSoa}, m.Answer...)
					} else {
						frames = append(frames, packXfr(t, xfrReply(q, xfrSoa)))
					}
					tc.change(m)
					frames = append(frames, packXfr(t, m))
					got, err := collectXfr(t, startXfr(t, new(Transfer), q, frames...))
					if err == nil || len(got) != len(frames)-1 {
						t.Errorf("first=%t: got %d envelopes, %v", first, len(got), err)
					}
				}
			})
		}
	}
}

func TestXfrInBadQuery(t *testing.T) {
	for _, ns := range [][]RR{nil, {xfrA}, {(*SOA)(nil)}} {
		q := new(Msg).SetIxfr("miek.nl.", 1, ".", ".")
		q.Ns = ns
		if ch, err := new(Transfer).In(q, ""); ch != nil || !errors.Is(err, ErrSoa) {
			t.Errorf("invalid IXFR: got %v, want ErrSoa", err)
		}
	}
	for _, q := range []*Msg{{}, nil} {
		if ch, err := new(Transfer).In(q, ""); ch != nil || err == nil {
			t.Error("accepted missing question")
		}
	}
}

func TestXfrReadMsg(t *testing.T) {
	q := new(Msg).SetAxfr("miek.nl.")
	reply := xfrReply(q, xfrSoa, xfrSoa)
	valid := packXfr(t, reply)
	count := func(off int, n uint16) []byte {
		p := bytes.Clone(valid)
		binary.BigEndian.PutUint16(p[off:], n)
		return p
	}
	question := packXfr(t, q)
	soa := packXfr(t, xfrReply(q, xfrSoa))
	soa = soa[:len(soa)-4]
	// End exactly at a field boundary and make RDLENGTH agree.
	length := len(question) + len("\x04miek\x02nl\x00") + 8
	binary.BigEndian.PutUint16(soa[length:], uint16(len(soa)-length-2))
	mx := packXfr(t, xfrReply(q, xfrMX))[:length+4]
	binary.BigEndian.PutUint16(mx[length:], 2) // Preference without exchange.
	a := &A{Hdr: *xfrA.Header()}
	ts := new(Msg).SetTsig("axfr.", HmacSHA256, 300, 1).IsTsig()
	extra := func(rrs ...RR) []byte {
		m := reply.Copy()
		m.Extra = rrs
		return packXfr(t, m)
	}
	for _, tc := range []struct {
		name    string
		frame   []byte
		partial bool
		want    error
	}{
		{"partial_frame", valid, true, io.ErrUnexpectedEOF},
		{"short_header", valid[:11], false, nil},
		{"QDCOUNT", valid[:12], false, nil},
		{"short_qtype", question[:len(question)-4], false, nil},
		{"short_qclass", question[:len(question)-2], false, nil},
		{"ANCOUNT", count(6, 3), false, nil},
		{"uncounted_answer", count(6, 1), false, nil},
		{"NSCOUNT", count(8, 1), false, nil},
		{"ARCOUNT", count(10, 1), false, nil},
		{"short_soa", soa, false, nil},
		{"short_mx", mx, false, nil},
		{"empty_a", packXfr(t, xfrReply(q, a)), false, nil},
		{"duplicate_tsig", extra(ts, ts), false, errTsigPosition},
		{"misplaced_tsig", extra(ts, xfrA), false, errTsigPosition},
		{"answer_tsig", packXfr(t, xfrReply(q, ts)), false, errTsigPosition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer func() { _ = client.Close() }()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { _ = server.Close() }()
				n := len(tc.frame)
				if tc.partial {
					n++
				}
				_, _ = server.Write(append(binary.BigEndian.AppendUint16(nil, uint16(n)), tc.frame...))
			}()
			m, err := (&Transfer{Conn: &Conn{Conn: client}}).ReadMsg()
			<-done
			if m != nil || err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("got message=%t, err=%v, expected rejection (%v)", m != nil, err, tc.want)
			}
		})
	}
}

func signedXfrStart(t *testing.T, q *Msg) ([]byte, string) {
	t.Helper()
	q.SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix())
	_, mac, err := TsigGenerate(q.Copy(), tsigSecret["axfr."], "", false)
	if err != nil {
		t.Fatal(err)
	}
	return signXFRMsgWithPrefix(t, xfrReply(q, xfrSoa), "axfr.", tsigSecret["axfr."], mac, nil, false)
}

func TestXfrInTsigDelivery(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"verified", nil},
		{"bad_mac", ErrSig},
		{"unsigned_end", ErrNoSig},
		{"disconnect", ErrNoSig},
		{"unsigned_bad_id", ErrId},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := new(Msg).SetAxfr("miek.nl.")
			first, mac := signedXfrStart(t, q)
			a, mx := packXfr(t, xfrReply(q, xfrA)), packXfr(t, xfrReply(q, xfrMX))
			last, _ := signXFRMsgWithPrefix(t, xfrReply(q, xfrSoa), "axfr.", tsigSecret["axfr."], mac, bytes.Join([][]byte{a, mx}, nil), true)
			frames := [][]byte{first, a, mx, last}
			switch tc.name {
			case "bad_mac":
				last[len(last)-7] ^= 1
			case "unsigned_end":
				frames[3] = packXfr(t, xfrReply(q, xfrSoa))
			case "disconnect":
				frames = frames[:3]
			case "unsigned_bad_id":
				mx[0] ^= 1
			}
			tr := &Transfer{TsigSecret: tsigSecret}
			got, err := collectXfr(t, startXfr(t, tr, q, frames...))
			want := xfrTestData
			if tc.want != nil {
				want = want[:1]
			}
			if !errors.Is(err, tc.want) || len(got) != len(want) {
				t.Fatalf("got %d envelopes, %v, want %d, %v", len(got), err, len(want), tc.want)
			}
			for i, rrs := range got {
				if len(rrs) != 1 || !IsDuplicate(rrs[0], want[i]) {
					t.Fatalf("message %d out of order: %v", i, rrs)
				}
			}
			if len(tr.tsigUnsignedBuf) != 0 {
				t.Error("retained unsigned data after transfer")
			}
		})
	}
}

func TestXfrInTsigMultipleSignatures(t *testing.T) {
	q := new(Msg).SetIxfr("miek.nl.", 1, ".", ".")
	first, mac := signedXfrStart(t, q)
	deleted := packXfr(t, xfrReply(q, xfrSOA(1), xfrA))
	added, mac := signXFRMsgWithPrefix(t, xfrReply(q, xfrSoa), "axfr.", tsigSecret["axfr."], mac, deleted, true)
	change := packXfr(t, xfrReply(q, xfrMX))
	last, _ := signXFRMsgWithPrefix(t, xfrReply(q, xfrSoa), "axfr.", tsigSecret["axfr."], mac, change, true)
	for _, tamper := range []bool{false, true} {
		mid := bytes.Clone(change)
		if tamper {
			mid[len(mid)-2] ^= 1
		}
		tr := &Transfer{TsigSecret: tsigSecret}
		got, err := collectXfr(t, startXfr(t, tr, q, first, deleted, added, mid, last))
		if tamper {
			if !errors.Is(err, ErrSig) || len(got) != 3 {
				t.Fatalf("got %d messages, %v, want only the first authenticated group and ErrSig", len(got), err)
			}
		} else if err != nil || len(got) != 5 {
			t.Fatalf("got %d messages, %v, want both authenticated groups", len(got), err)
		}
	}
}

func TestXfrInClose(t *testing.T) {
	for _, action := range []string{"read", "drain", "send", "error"} {
		t.Run(action, func(t *testing.T) {
			before := runtime.NumGoroutine()
			synctest.Test(t, func(t *testing.T) {
				for range 10 {
					client, server := net.Pipe()
					tr := &Transfer{Conn: &Conn{Conn: client}}
					go func() { _, _ = (&Conn{Conn: server}).ReadMsgHeader(nil) }()
					q := new(Msg).SetAxfr("miek.nl.")
					ch, err := tr.In(q, "")
					if err != nil {
						t.Fatal(err)
					}
					switch action {
					case "send":
						writeTCPFrame(t, server, packXfr(t, xfrReply(q, xfrSoa, xfrSoa)))
					case "error":
						writeTCPFrame(t, server, packXfr(t, xfrReply(q, xfrA)))
					}
					synctest.Wait()
					if err := tr.Close(); err != nil {
						t.Fatal(err)
					}
					if action != "drain" {
						synctest.Wait()
					}
					_ = server.Close()
					if action == "drain" {
						e, ok := <-ch
						if !ok || e.Error == nil {
							t.Fatalf("incomplete transfer ended without error: %v, ok=%t", e, ok)
						}
						if extra, ok := <-ch; ok {
							t.Fatalf("unexpected extra envelope after error: %v", extra)
						}
						continue
					}
					select {
					case e, ok := <-ch:
						if ok && action != "send" && e.Error == nil {
							t.Fatalf("non-error envelope survived Close: %v", e)
						}
					default:
						t.Fatal("transfer still blocked after Close")
					}
				}
			})
			// NumGoroutine counts the whole process. Wait outside the
			// bubble for goroutines that are finishing to leave the count.
			deadline := time.Now().Add(time.Second)
			for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if delta := runtime.NumGoroutine() - before; delta > 0 {
				t.Fatalf("%d goroutines leaked", delta)
			}
		})
	}
}

func TestXfrInTLS(t *testing.T) {
	cert, err := tls.X509KeyPair(CertPEMBlock, KeyPEMBlock)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		maxVersion     uint16
		server, client []string
		ok             bool
	}{
		{"tls12", tls.VersionTLS12, []string{"dot"}, nil, false},
		{"tls13", tls.VersionTLS13, []string{"dot"}, nil, true},
		{"custom", tls.VersionTLS13, []string{"dot"}, []string{"custom"}, true},
		{"padding", tls.VersionTLS13, []string{"dot"}, nil, true},
		{"no_alpn", tls.VersionTLS13, nil, nil, false},
		{"wrong_alpn", tls.VersionTLS13, []string{"other", "dot"}, []string{"other", "dot"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tc.maxVersion, NextProtos: tc.server}
			ln, err := tls.Listen("tcp", "127.0.0.1:0", config)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				peer := &Conn{Conn: c}
				q, err := peer.ReadMsg()
				if err != nil {
					return
				}
				if !tc.ok {
					t.Error("sent a query without negotiating XoT")
					return
				}
				if tc.name == "padding" {
					padding := xfrReply(q).SetEdns0(1232, false)
					padding.IsEdns0().Option = []EDNS0{&EDNS0_PADDING{Padding: make([]byte, 12)}}
					for _, m := range []*Msg{xfrReply(q, xfrSoa), padding, xfrReply(q, xfrSoa)} {
						if err := peer.WriteMsg(m); err != nil {
							t.Error(err)
							return
						}
					}
					return
				}
				if err := peer.WriteMsg(xfrReply(q, xfrSoa, xfrA, xfrSoa)); err != nil {
					t.Error(err)
				}
			}()
			defer func() { _ = ln.Close(); <-done }()
			cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, NextProtos: slices.Clone(tc.client)}
			tr := &Transfer{TLS: cfg}
			ch, err := tr.In(new(Msg).SetAxfr("miek.nl."), ln.Addr().String())
			if err == nil {
				defer func() { _ = tr.Close() }()
			}
			if cfg.MinVersion != tls.VersionTLS12 || !slices.Equal(cfg.NextProtos, tc.client) {
				t.Error("mutated caller TLS config")
			}
			if !tc.ok {
				if err == nil {
					for range ch {
					}
					t.Error("accepted incompatible TLS connection")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			state := tr.Conn.Conn.(*tls.Conn).ConnectionState()
			if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "dot" {
				t.Errorf("negotiated %x, %q", state.Version, state.NegotiatedProtocol)
			}
			got, err := collectXfr(t, ch)
			want := 1
			if tc.name == "padding" {
				want = 2
			}
			if err != nil || len(got) != want {
				t.Fatalf("XoT: %v, %v", got, err)
			}
		})
	}
}

func FuzzXfrIn(f *testing.F) {
	for _, ixfr := range []bool{false, true} {
		q := new(Msg).SetAxfr("miek.nl.")
		if ixfr {
			q.SetIxfr("miek.nl.", 1, ".", ".")
		}
		q.Id = 42
		f.Add(ixfr, false, packXfr(f, xfrReply(q, xfrSoa, xfrA, xfrSoa)))
		f.Add(ixfr, false, packXfr(f, xfrReply(q, xfrSoa, xfrSOA(1), xfrSoa, xfrSoa)))
		f.Add(ixfr, true, packXfr(f, xfrReply(q, xfrA)))
		f.Add(ixfr, true, packXfr(f, xfrReply(q, xfrSOA(1), xfrA)))
	}
	f.Fuzz(func(t *testing.T, ixfr, signed bool, frame []byte) {
		if len(frame) > MaxMsgSize {
			return
		}
		// synctest waits for both the scripted server and the reader to exit.
		synctest.Test(t, func(t *testing.T) {
			q := new(Msg).SetAxfr("miek.nl.")
			if ixfr {
				q.SetIxfr("miek.nl.", 1, ".", ".")
			}
			q.Id = 42
			tr := new(Transfer)
			frames := [][]byte{frame, packXfr(t, xfrReply(q, xfrSoa))}
			if signed {
				tr.TsigSecret = tsigSecret
				first, _ := signedXfrStart(t, q)
				// There is no authenticating MAC after this opening SOA.
				frames = append([][]byte{first}, frames...)
			}
			got, err := collectXfr(t, startXfr(t, tr, q, frames...))
			if signed && (err == nil || len(got) != 1 || len(got[0]) != 1 || !IsDuplicate(got[0][0], xfrSoa)) {
				t.Fatalf("got %d envelopes, %v, want only the signed opening and an error", len(got), err)
			}
		})
	})
}

func TestXfrInLimits(t *testing.T) {
	q := new(Msg).SetAxfr("miek.nl.")
	first := packXfr(t, xfrReply(q, xfrSoa))
	mid := packXfr(t, xfrReply(q, xfrA))
	for _, n := range []int{2, 3} {
		tr := &Transfer{MaxMessages: n}
		got, err := collectXfr(t, startXfr(t, tr, q, first, mid, first))
		if len(got) != n || (err == nil) != (n == 3) {
			t.Fatalf("limit %d: got %d envelopes, %v", n, len(got), err)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = server.Close() }()
		tr := &Transfer{Conn: &Conn{Conn: client}, MaxDuration: time.Second, ReadTimeout: 5 * time.Second}
		go func() { _, _ = (&Conn{Conn: server}).ReadMsgHeader(nil) }()
		start := time.Now()
		ch, err := tr.In(q, "")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tr.Close() }()
		time.Sleep(750 * time.Millisecond)
		writeTCPFrame(t, server, first)
		got, err := collectXfr(t, ch)
		if len(got) != 1 || err == nil || time.Since(start) != time.Second {
			t.Fatalf("got %d envelopes, %v after %v", len(got), err, time.Since(start))
		}
	})
}

func TestXfrCloseDuringHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	tr := &Transfer{TLS: &tls.Config{ServerName: "example.org"}, DialTimeout: 10 * time.Second}
	result := make(chan error, 1)
	go func() {
		_, err := tr.In(new(Msg).SetAxfr("miek.nl."), ln.Addr().String())
		result <- err
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// Leave the handshake waiting for the server's reply.
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- tr.Close() }()
	select {
	case err := <-result:
		if err == nil {
			t.Error("handshake succeeded after cancellation")
		}
	case <-time.After(2 * time.Second):
		_ = c.Close()
		if err := <-result; err != nil {
			t.Log(err)
		}
		t.Error("Close did not interrupt the handshake")
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
}

func TestXfrReadMsgReset(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	c, err := DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	if err := peer.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatal(err)
	}
	p := packXfr(t, xfrReply(new(Msg).SetAxfr("miek.nl."), xfrSoa, xfrSoa))
	if _, err := peer.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(p)+1)), p...)); err != nil {
		t.Fatal(err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if m, err := (&Transfer{Conn: c}).ReadMsg(); m != nil || err == nil {
		t.Fatalf("got message=%t, err=%v after TCP reset", m != nil, err)
	}
}

func TestXfrInCloseDeliversError(t *testing.T) {
	q := new(Msg).SetAxfr("miek.nl.")
	client, server := net.Pipe()
	tr := &Transfer{Conn: &Conn{Conn: client}}
	go func() {
		peer := &Conn{Conn: server}
		_, _ = peer.ReadMsgHeader(nil)
		_ = peer.WriteMsg(xfrReply(q, xfrSoa, xfrA))
	}()
	ch, err := tr.In(q, "")
	if err != nil {
		t.Fatal(err)
	}
	<-ch
	_ = tr.Close()
	if e := <-ch; e == nil || e.Error == nil {
		t.Error("incomplete zone ended without an error")
	}
}

func TestXfrInPaddingWithTSIGAndInterop(t *testing.T) {
	q := new(Msg).SetAxfr("miek.nl.")
	m := xfrReply(q).SetEdns0(1232, false)
	m.IsEdns0().Option = []EDNS0{&EDNS0_PADDING{Padding: make([]byte, 12)}}
	m.SetTsig("axfr.", HmacSHA256, 300, 1)
	s := &xfrState{id: q.Id, question: q.Question[0], phase: xfrFull}
	if _, err := s.accept(m); err != nil {
		t.Errorf("padded signed AXFR message rejected: %v", err)
	}

	// Missing Question (e.g. axfrdns) and non-empty Authority must be tolerated.
	noQ := xfrReply(q, xfrSoa, xfrSoa)
	noQ.Question = nil
	noQ.Ns = []RR{xfrSoa}
	got, err := collectXfr(t, startXfr(t, new(Transfer), q, packXfr(t, noQ)))
	if err != nil || len(got) != 1 {
		t.Fatalf("missing question / non-empty authority failed: len=%d err=%v", len(got), err)
	}

	// Escaped zone name equivalence (RFC 4343).
	escQ := new(Msg).SetAxfr(`my\032zone.test.`)
	escSOA := &SOA{
		Hdr:    RR_Header{Name: `my\ zone.test.`, Rrtype: TypeSOA, Class: ClassINET, Ttl: 3600},
		Ns:     "ns1.test.",
		Mbox:   "host.test.",
		Serial: 1,
	}
	escReply := xfrReply(escQ, escSOA, escSOA)
	escReply.Question[0].Name = `my\ zone.test.`
	got, err = collectXfr(t, startXfr(t, new(Transfer), escQ, packXfr(t, escReply)))
	if err != nil || len(got) != 1 {
		t.Fatalf("escaped zone name failed: len=%d err=%v", len(got), err)
	}
}

func TestXfrInEmptyDoesNotExtendIdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := new(Msg).SetAxfr("miek.nl.")
		client, server := net.Pipe()
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = server.Close() }()
			peer := &Conn{Conn: server}
			_, _ = peer.ReadMsgHeader(nil)
			writeTCPFrame(t, server, packXfr(t, xfrReply(q, xfrSoa)))
			for range 10 {
				select {
				case <-stop:
					return
				case <-time.After(40 * time.Millisecond):
				}
				p := packXfr(t, xfrReply(q))
				if _, err := server.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...)); err != nil {
					return
				}
			}
		}()
		tr := &Transfer{Conn: &Conn{Conn: client}, ReadTimeout: 100 * time.Millisecond}
		ch, err := tr.In(q, "")
		if err != nil {
			close(stop)
			<-done
			t.Fatal(err)
		}
		_, err = collectXfr(t, ch)
		close(stop)
		<-done
		if err == nil {
			t.Fatal("empty padding messages kept transfer alive past ReadTimeout")
		}
	})
}
