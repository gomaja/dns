package dns

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRequestTruncateAnswer(t *testing.T) {
	m := new(Msg)
	m.SetQuestion("large.example.com.", TypeSRV)

	reply := new(Msg)
	reply.SetReply(m)
	for i := 1; i < 200; i++ {
		reply.Answer = append(reply.Answer, testRR(
			fmt.Sprintf("large.example.com. 10 IN SRV 0 0 80 10-0-0-%d.default.pod.k8s.example.com.", i)))
	}

	reply.Truncate(MinMsgSize)
	if want, got := MinMsgSize, reply.Len(); want < got {
		t.Errorf("message length should be below %d bytes, got %d bytes", want, got)
	}
	if !reply.Truncated {
		t.Errorf("truncated bit should be set")
	}
}

func TestRequestTruncateExtra(t *testing.T) {
	m := new(Msg)
	m.SetQuestion("large.example.com.", TypeSRV)

	reply := new(Msg)
	reply.SetReply(m)
	for i := 1; i < 200; i++ {
		reply.Extra = append(reply.Extra, testRR(
			fmt.Sprintf("large.example.com. 10 IN SRV 0 0 80 10-0-0-%d.default.pod.k8s.example.com.", i)))
	}

	reply.Truncate(MinMsgSize)
	if want, got := MinMsgSize, reply.Len(); want < got {
		t.Errorf("message length should be below %d bytes, got %d bytes", want, got)
	}
	if len(reply.Extra) != 0 {
		t.Errorf("kept %d records of oversized Additional RRset", len(reply.Extra))
	}
	if reply.Truncated {
		t.Error("dropping optional Additional records set TC")
	}
}

func TestRequestTruncateExtraEdns0(t *testing.T) {
	const size = 4096

	m := new(Msg)
	m.SetQuestion("large.example.com.", TypeSRV)
	m.SetEdns0(size, true)

	reply := new(Msg)
	reply.SetReply(m)
	for i := 1; i < 200; i++ {
		reply.Extra = append(reply.Extra, testRR(
			fmt.Sprintf("large.example.com. 10 IN SRV 0 0 80 10-0-0-%d.default.pod.k8s.example.com.", i)))
	}
	reply.SetEdns0(size, true)

	reply.Truncate(size)
	if want, got := size, reply.Len(); want < got {
		t.Errorf("message length should be below %d bytes, got %d bytes", want, got)
	}
	if reply.Truncated {
		t.Error("dropping optional Additional records set TC")
	}
	opt := reply.Extra[len(reply.Extra)-1]
	if opt.Header().Rrtype != TypeOPT {
		t.Errorf("expected last RR to be OPT")
	}
}

func TestRequestTruncateExtraRegression(t *testing.T) {
	const size = 2048

	m := new(Msg)
	m.SetQuestion("large.example.com.", TypeSRV)
	m.SetEdns0(size, true)

	reply := new(Msg)
	reply.SetReply(m)
	for i := 1; i < 33; i++ {
		reply.Answer = append(reply.Answer, testRR(
			fmt.Sprintf("large.example.com. 10 IN SRV 0 0 80 10-0-0-%d.default.pod.k8s.example.com.", i)))
	}
	for i := 1; i < 33; i++ {
		reply.Extra = append(reply.Extra, testRR(
			fmt.Sprintf("10-0-0-%d.default.pod.k8s.example.com. 10 IN A 10.0.0.%d", i, i)))
	}
	reply.SetEdns0(size, true)

	reply.Truncate(size)
	if want, got := size, reply.Len(); want < got {
		t.Errorf("message length should be below %d bytes, got %d bytes", want, got)
	}
	if len(reply.Answer) != 32 || len(reply.Extra) >= 33 {
		t.Errorf("expected 32 answers and reduced Additional, got %d and %d", len(reply.Answer), len(reply.Extra))
	}
	if reply.Truncated {
		t.Error("dropping optional Additional records set TC")
	}
	opt := reply.Extra[len(reply.Extra)-1]
	if opt.Header().Rrtype != TypeOPT {
		t.Errorf("expected last RR to be OPT")
	}
}

func TestTruncation(t *testing.T) {
	reply := new(Msg)

	for i := 0; i < 61; i++ {
		reply.Answer = append(reply.Answer, testRR(fmt.Sprintf("http.service.tcp.srv.k8s.example.org. 5 IN SRV 0 0 80 10-144-230-%d.default.pod.k8s.example.org.", i)))
	}

	for i := 0; i < 5; i++ {
		reply.Extra = append(reply.Extra, testRR(fmt.Sprintf("ip-10-10-52-5%d.subdomain.example.org. 5 IN A 10.10.52.5%d", i, i)))
	}

	for i := 0; i < 5; i++ {
		reply.Ns = append(reply.Ns, testRR(fmt.Sprintf("srv.subdomain.example.org. 5 IN NS ip-10-10-33-6%d.subdomain.example.org.", i)))
	}

	for bufsize := 1024; bufsize <= 4096; bufsize += 12 {
		m := new(Msg)
		m.SetQuestion("http.service.tcp.srv.k8s.example.org.", TypeSRV)
		m.SetEdns0(uint16(bufsize), true)

		copy := reply.Copy()
		copy.SetReply(m)

		copy.Truncate(bufsize)
		if want, got := bufsize, copy.Len(); want < got {
			t.Errorf("message length should be below %d bytes, got %d bytes", want, got)
		}
	}
}

func TestRequestTruncateAnswerExact(t *testing.T) {
	// Header and question use 35 bytes, each compressed A record uses 16.
	const size = 867
	reply := new(Msg).SetReply(new(Msg).SetQuestion("large.example.com.", TypeA))
	for i := 1; i <= 52; i++ {
		reply.Answer = append(reply.Answer, testRR(fmt.Sprintf("large.example.com. 10 IN A 127.0.0.%d", i)))
	}
	reply.Truncate(size)
	if reply.Len() != size || len(reply.Answer) != 52 || reply.Truncated {
		t.Fatalf("exact fit: length %d, answers %d, TC %t", reply.Len(), len(reply.Answer), reply.Truncated)
	}

	reply.Answer = append(reply.Answer, testRR("large.example.com. 10 IN A 127.0.0.53"))
	reply.Truncate(size)
	if len(reply.Answer) != 0 || !reply.Truncated {
		t.Fatalf("oversized RRset: kept %d of 53, TC %t", len(reply.Answer), reply.Truncated)
	}
}

func truncateTXT() []RR {
	rrs := make([]RR, 60)
	for i := range rrs {
		rrs[i] = &TXT{
			Hdr: RR_Header{Name: "large.example.", Rrtype: TypeTXT, Class: ClassINET},
			Txt: []string{fmt.Sprintf("%02d-%s", i, strings.Repeat("x", 80))},
		}
	}
	return rrs
}

func TestTruncateRRsets(t *testing.T) {
	for _, size := range []int{512, 1232} {
		for _, section := range []string{"Answer", "Ns", "Extra"} {
			t.Run(fmt.Sprintf("%s/%d", section, size), func(t *testing.T) {
				m := new(Msg).SetReply(new(Msg).SetQuestion("large.example.", TypeTXT))
				switch section {
				case "Answer":
					m.Answer = truncateTXT()
				case "Ns":
					m.Ns = truncateTXT()
				case "Extra":
					m.Extra = truncateTXT()
				}
				m.Truncate(size)
				if n := len(m.Answer) + len(m.Ns) + len(m.Extra); n != 0 || m.Truncated != (section != "Extra") {
					t.Fatalf("kept %d of 60 records, TC %t", n, m.Truncated)
				}
			})
		}
	}
}

func TestTruncateMultipleRRsets(t *testing.T) {
	m := new(Msg).SetReply(new(Msg).SetQuestion("large.example.", TypeANY))
	m.Answer = []RR{testRR("large.example. IN A 192.0.2.1"), testRR("large.example. IN A 192.0.2.2")}
	m.Answer = append(m.Answer, truncateTXT()...)
	m.Truncate(512)
	if !m.Truncated || len(m.Answer) != 2 || !IsRRset(m.Answer) || m.Answer[0].Header().Rrtype != TypeA {
		t.Fatalf("expected just the two A records, got %d answers, TC %t", len(m.Answer), m.Truncated)
	}
}

func TestTruncateInterleaved(t *testing.T) {
	m := new(Msg).SetReply(new(Msg).SetQuestion("large.example.", TypeTXT))
	other := testRR("large.example. CH TXT other")
	m.Answer = append([]RR{other}, truncateTXT()...)
	m.Answer[1].Header().Name = "\\076ARGE.example."
	m.Answer[1].Header().Ttl = 42
	m.Truncate(512)
	if !m.Truncated || len(m.Answer) != 1 || m.Answer[0] != other {
		t.Fatalf("expected just the CH RRset, got %d records, TC %t", len(m.Answer), m.Truncated)
	}
}

func TestTruncatePreservesOrder(t *testing.T) {
	m := new(Msg).SetReply(new(Msg).SetQuestion("large.example.", TypeANY))
	m.Answer = []RR{testRR("large.example. IN A 192.0.2.1"), testRR("large.example. IN AAAA 2001:db8::1"), testRR("large.example. IN A 192.0.2.2")}
	m.SetEdns0(512, true)
	m.Extra = append(m.Extra, testRR("ns.example. IN A 192.0.2.3"))
	opt := m.IsEdns0()
	m.Truncate(512)
	if m.Extra[0] != opt || m.Compress {
		t.Error("changed an unsigned reply that fit without compression")
	}
	second := m.Answer[1]
	m.Extra = append(m.Extra, truncateTXT()...)
	m.Truncated = true
	m.Truncate(512)
	if !m.Truncated || len(m.Answer) != 3 || m.Answer[1] != second {
		t.Error("changed a complete Answer section or cleared TC")
	}
}

func TestTruncateRRSIG(t *testing.T) {
	m := new(Msg).SetReply(new(Msg).SetQuestion("large.example.", TypeANY))
	a := testRR("large.example. IN A 192.0.2.1")
	sig := testRR("LARGE.example. IN RRSIG A 8 2 60 20300101000000 20200101000000 1 example. AQID")
	// Interleave the signatures for two different types at the same owner.
	m.Answer = append([]RR{a}, truncateTXT()...)
	m.Answer = append(m.Answer, sig, testRR("large.example. IN RRSIG TXT 8 2 60 20300101000000 20200101000000 1 example. AQID"))
	m.Truncate(512)
	if !m.Truncated || len(m.Answer) != 2 || m.Answer[0] != a || m.Answer[1] != sig {
		t.Fatalf("expected A and its RRSIG, got %d records, TC %t", len(m.Answer), m.Truncated)
	}

	// A covered RRset must not survive without its last signature.
	m.Answer = []RR{a, sig, testRR("large.example. IN RRSIG A 8 2 60 20300101000000 20200101000000 2 example. " + strings.Repeat("AQID", 160))}
	m.Truncated = false
	m.Truncate(512)
	if !m.Truncated || len(m.Answer) != 0 {
		t.Fatalf("retained %d records without all signatures, TC %t", len(m.Answer), m.Truncated)
	}
}

func TestTruncateReferralGlue(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		wantTC       bool
	}{
		{"in-domain", "ns.child.example.", true},
		{"sibling", "ns.other.example.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := new(Msg).SetReply(new(Msg).SetQuestion("www.child.example.", TypeA))
			m.Ns = []RR{testRR("child.example. IN NS " + tc.target)}
			for i := 1; i <= 60; i++ {
				m.Extra = append(m.Extra, testRR(fmt.Sprintf("%s IN A 192.0.2.%d", strings.ToUpper(tc.target), i)))
			}
			m.Truncate(512)
			if len(m.Ns) != 1 || len(m.Extra) != 0 || m.Truncated != tc.wantTC {
				t.Fatalf("authority %d, additional %d, TC %t", len(m.Ns), len(m.Extra), m.Truncated)
			}
		})
	}
}

func TestTruncatePrioritizesGlue(t *testing.T) {
	m := new(Msg).SetReply(new(Msg).SetQuestion("www.child.example.", TypeA))
	m.Ns = []RR{testRR("child.example. IN NS ns.child.example.")}
	glue := testRR("ns.child.example. IN AAAA 2001:db8::1")
	m.Extra = append(truncateTXT(), glue)
	m.Truncate(512)
	if m.Truncated || len(m.Extra) != 1 || m.Extra[0] != glue {
		t.Fatalf("expected just the in-domain glue, got %d records, TC %t", len(m.Extra), m.Truncated)
	}
}

func signedTruncateReply(q *Msg) *Msg {
	m := new(Msg).SetReply(q)
	m.Answer = truncateTXT()
	m.SetEdns0(1232, true)
	m.SetTsig("key.example.", HmacSHA256, 300, time.Now().Unix())
	return m
}

func signTruncateReply(t *testing.T, m *Msg) []byte {
	t.Helper()
	wire, _, err := TsigGenerate(m.Copy(), testSecret, "", false)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func checkTruncatedWire(t *testing.T, wire []byte, q *Msg, mac string) {
	t.Helper()
	var got Msg
	if err := got.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	if !got.Response || got.Id != q.Id || !got.Truncated || len(got.Question) != 1 || got.Question[0] != q.Question[0] ||
		len(got.Answer) != 0 || len(got.Ns) != 0 || len(got.Extra) != 2 {
		t.Fatalf("unexpected reply: TC %t, counts %d/%d/%d/%d", got.Truncated, len(got.Question), len(got.Answer), len(got.Ns), len(got.Extra))
	}
	opt, tsig := got.IsEdns0(), got.IsTsig()
	if opt == nil || got.Extra[0] != opt || !opt.Do() || opt.UDPSize() != 1232 ||
		tsig == nil || tsig.Hdr.Name != "key.example." || tsig.Algorithm != HmacSHA256 {
		t.Fatal("expected original OPT followed by TSIG")
	}
	if err := TsigVerify(wire, testSecret, mac, false); err != nil {
		t.Fatal(err)
	}
}

func TestTruncateTSIG(t *testing.T) {
	q := new(Msg).SetQuestion("large.example.", TypeTXT)
	for _, size := range []int{512, 1232} {
		for _, compress := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/compress=%t", size, compress), func(t *testing.T) {
				m := signedTruncateReply(q)
				m.Compress = compress
				before := len(signTruncateReply(t, m))
				if before <= 5000 {
					t.Fatalf("test reply only %d bytes", before)
				}
				m.Truncate(size)
				wire := signTruncateReply(t, m)
				if len(wire) > size {
					t.Fatalf("signed reply %d bytes exceeds %d", len(wire), size)
				}
				checkTruncatedWire(t, wire, q, "")
				t.Logf("signed reply %d -> %d bytes", before, len(wire))
			})
		}
	}
}

func TestTruncateTSIGSmallBudget(t *testing.T) {
	q := new(Msg).SetQuestion("large.example.", TypeTXT)
	m := signedTruncateReply(q)
	m.Answer = m.Answer[:1]
	m.Ns = []RR{testRR("example. IN NS ns.example.")}
	m.Extra = append([]RR{testRR("ns.example. IN A 192.0.2.1")}, m.Extra...)
	m.Truncate(20)
	checkTruncatedWire(t, signTruncateReply(t, m), q, "")

	// Even without any ordinary records the mandatory fields exceed 20 bytes.
	m.Truncated = false
	m.Truncate(20)
	checkTruncatedWire(t, signTruncateReply(t, m), q, "")

	m.Truncated = false
	m.Extra = append([]RR{testRR("ns.example. IN A 192.0.2.1")}, m.Extra...)
	m.Truncate(20)
	checkTruncatedWire(t, signTruncateReply(t, m), q, "")
}

func TestTruncateTSIGForcesTruncation(t *testing.T) {
	q := new(Msg).SetQuestion("large.example.", TypeTXT)
	m := signedTruncateReply(q)
	m.Answer = []RR{testRR("large.example. IN CNAME missing.example.")}
	m.Rcode = RcodeNameError
	m.Ns = append(truncateTXT()[:4], testRR("large.example. IN RRSIG TXT 8 2 60 20300101000000 20200101000000 1 example. AQI="))
	m.Compress = true
	unsigned := m.Copy()
	unsigned.Extra = unsigned.Extra[:len(unsigned.Extra)-1]
	wire, err := unsigned.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m.Truncate(len(wire))
	if m.Rcode != RcodeSuccess {
		t.Fatalf("expected NOERROR on TSIG-induced truncation, got %d", m.Rcode)
	}
	checkTruncatedWire(t, signTruncateReply(t, m), q, "")

	// Even a reply with no optional records can exceed the limit solely
	// because of TSIG.
	m.Rcode = RcodeNameError
	m.Truncated = false
	m.Truncate(len(signTruncateReply(t, m)) - 1)
	if !m.Truncated || m.Rcode != RcodeSuccess {
		t.Fatalf("minimal reply: TC %t, RCODE %d", m.Truncated, m.Rcode)
	}
}

func TestTruncateTSIGExact(t *testing.T) {
	for _, alg := range []string{HmacSHA1, HmacSHA224, "HMAC-SHA256.", HmacSHA384, HmacSHA512} {
		t.Run(alg, func(t *testing.T) {
			m := signedTruncateReply(new(Msg).SetQuestion("large.example.", TypeTXT))
			m.Answer = m.Answer[:5]
			m.Compress = true
			m.IsTsig().Algorithm = alg
			m.IsTsig().MAC = "0102" // Signing replaces an existing MAC.
			m.IsTsig().MACSize = 2
			size := len(signTruncateReply(t, m))
			m.Truncate(size)
			if m.Truncated || len(m.Answer) != 5 || len(signTruncateReply(t, m)) != size {
				t.Fatal("dropped an exact fit")
			}
			m.Truncate(size - 1)
			if !m.Truncated || len(m.Answer) != 0 || len(signTruncateReply(t, m)) >= size {
				t.Fatal("failed to reserve the full generated MAC")
			}
		})
	}
}

func TestTruncateTSIGErrorSize(t *testing.T) {
	for _, code := range []uint16{RcodeBadKey, RcodeBadSig, RcodeBadTime} {
		m := signedTruncateReply(new(Msg).SetQuestion("large.example.", TypeTXT))
		m.Answer = m.Answer[:1]
		m.Compress = true
		tsig := m.IsTsig()
		tsig.Error = code
		if code == RcodeBadTime {
			tsig.OtherLen = 6
			tsig.OtherData = "000000000001"
		}
		size := len(signTruncateReply(t, m))
		m.Truncate(size)
		if m.Truncated || len(m.Answer) != 1 || m.IsTsig() != tsig {
			t.Fatalf("TSIG error %d: changed exact fit", code)
		}
		m.Truncate(size - 1)
		if !m.Truncated || len(m.Answer) != 0 || len(signTruncateReply(t, m)) >= size {
			t.Fatalf("TSIG error %d: exceeded budget", code)
		}
	}
}

func TestTruncateTSIGSignedRRsetExact(t *testing.T) {
	m := signedTruncateReply(new(Msg).SetQuestion("large.example.", TypeTXT))
	m.Answer = append(m.Answer[:1], testRR("large.example. IN RRSIG TXT 8 2 60 20300101000000 20200101000000 1 example. AQI="))
	m.Compress = true
	size := len(signTruncateReply(t, m))
	m.Truncate(size)
	if m.Truncated || len(m.Answer) != 2 || len(signTruncateReply(t, m)) != size {
		t.Fatal("dropped an exact fit with a padded signature")
	}
}

func TestTruncateTSIGOptionalExtra(t *testing.T) {
	m := signedTruncateReply(new(Msg).SetQuestion("www.example.", TypeA))
	m.Answer = []RR{testRR("www.example. IN A 192.0.2.1")}
	m.Ns = []RR{testRR("example. IN NS ns.example.")}
	opt, tsig := m.IsEdns0(), m.IsTsig()
	m.Extra = append([]RR{opt, testRR("ns.example. IN A 192.0.2.2")}, truncateTXT()...)
	m.Extra = append(m.Extra, tsig)
	m.Truncate(512)
	if m.Truncated || len(m.Answer) != 1 || len(m.Ns) != 1 || len(m.Extra) != 3 || m.Extra[1] != opt || m.IsTsig() != tsig {
		t.Fatalf("TC %t, counts %d/%d/%d", m.Truncated, len(m.Answer), len(m.Ns), len(m.Extra))
	}
	wire := signTruncateReply(t, m)
	if len(wire) > 512 || TsigVerify(wire, testSecret, "", false) != nil {
		t.Fatal("invalid signed response")
	}
}

func TestTruncateTSIGUDP(t *testing.T) {
	srv, addr, _, err := RunLocalUDPServer("127.0.0.1:0", func(s *Server) {
		s.TsigSecret = map[string]string{"key.example.": testSecret}
		s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
			if err := w.TsigStatus(); err != nil {
				t.Error(err)
				return
			}
			m := signedTruncateReply(q)
			m.Truncate(512)
			if err := w.WriteMsg(m); err != nil {
				t.Error(err)
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Shutdown() }()
	conn, err := net.Dial("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	q := new(Msg).SetQuestion("large.example.", TypeTXT)
	q.SetEdns0(512, true).SetTsig("key.example.", HmacSHA256, 300, time.Now().Unix())
	query, mac, err := TsigGenerate(q, testSecret, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	// Read the entire datagram so a short receive buffer cannot hide an overrun.
	buf := make([]byte, MaxMsgSize)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n > 512 {
		t.Fatalf("signed UDP reply was %d bytes", n)
	}
	checkTruncatedWire(t, buf[:n], q, mac)
	t.Logf("verified %d-byte UDP reply from %s", n, addr)
}

func TestTruncateRegroupAliasAndMinimalTSIG(t *testing.T) {
	reply := func(name string, qtype uint16) *Msg { return new(Msg).SetReply(new(Msg).SetQuestion(name, qtype)) }

	// Answer overflows as given, but fits once regrouped; subsequent sections must not vanish with TC=0.
	host := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + ".net."
	m := reply("example.org.", TypeANY)
	m.Answer = []RR{
		testRR("s.example.org. SRV 0 0 1 a.example.org."),
		testRR("example.org. TXT " + strings.Repeat("x", 90)),
		testRR("example.org. MX 10 " + host),
		testRR("s.example.org. SRV 0 0 1 " + host),
	}
	m.Ns = []RR{testRR("example.org. NS ns1.example.org.")}
	m.Truncate(512)
	if len(m.Ns) == 0 && !m.Truncated {
		t.Error("Authority dropped with TC=0")
	}

	// Complete CNAME answer: overflowing zone NS addresses in Additional are optional (RFC 2181 §9).
	m = reply("www.example.", TypeCNAME)
	m.Authoritative = true
	m.Answer = []RR{testRR("www.example. CNAME web.example.")}
	m.Ns = []RR{testRR("example. NS ns.example.")}
	for i := 1; i <= 60; i++ {
		m.Extra = append(m.Extra, testRR(fmt.Sprintf("ns.example. A 192.0.2.%d", i)))
	}
	m.Truncate(512)
	if m.Truncated {
		t.Error("optional Additional data set TC=1 on complete CNAME answer")
	}

	// Unsigned reply fits with TC=0, so TSIG alone forces truncation; RFC 8945 §5.3 requires minimal NOERROR reply.
	m = reply("mail.example.", TypeANY)
	m.Answer = []RR{
		testRR("mail.example. MX 10 mx.example."),
		testRR("mail.example. TXT " + strings.Repeat("y", 200) + " " + strings.Repeat("z", 200)),
	}
	for i := 1; i <= 30; i++ {
		m.Extra = append(m.Extra, testRR(fmt.Sprintf("mx.example. A 192.0.2.%d", i)))
	}
	unsigned := m.Copy()
	unsigned.Truncate(512)
	m.SetTsig("key.example.", HmacSHA256, 300, 0)
	m.Truncate(512)
	if !unsigned.Truncated && (len(m.Answer) != 0 || len(m.Ns) != 0 || !m.Truncated || m.Rcode != RcodeSuccess) {
		t.Errorf("signed reply is not minimal NOERROR+TC+Question+TSIG: ans=%d ns=%d tc=%v rcode=%d",
			len(m.Answer), len(m.Ns), m.Truncated, m.Rcode)
	}
}

func BenchmarkMsgTruncate(b *testing.B) {
	const size = 2048

	m := new(Msg)
	m.SetQuestion("example.com.", TypeA)
	m.SetEdns0(size, true)

	reply := new(Msg)
	reply.SetReply(m)
	for i := 1; i < 33; i++ {
		reply.Answer = append(reply.Answer, testRR(
			fmt.Sprintf("large.example.com. 10 IN SRV 0 0 80 10-0-0-%d.default.pod.k8s.example.com.", i)))
	}
	for i := 1; i < 33; i++ {
		reply.Extra = append(reply.Extra, testRR(
			fmt.Sprintf("10-0-0-%d.default.pod.k8s.example.com. 10 IN A 10.0.0.%d", i, i)))
	}

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		b.StopTimer()
		copy := reply.Copy()
		b.StartTimer()

		copy.Truncate(size)
	}
}
