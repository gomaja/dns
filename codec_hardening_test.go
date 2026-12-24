package dns

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
)

// Three full labels take 192 octets. The fourth length and root take two.
func codecName(size int, octet string) string {
	return strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat(octet, size-194) + "."
}

func TestCodecFinalDot(t *testing.T) {
	// The parity of the backslashes is independent of UTF-8 rune width.
	for _, tc := range []struct {
		name string
		want bool
	}{
		{`é\.`, false}, {`é\\.`, true}, {`é\..`, true},
	} {
		if _, err := PackDomainName(tc.name, make([]byte, 16), 0, nil, false); (err == nil) != tc.want {
			t.Errorf("PackDomainName(%q): %v", tc.name, err)
		}
	}
}

func TestCodecNameLimits(t *testing.T) {
	for _, octet := range []string{"b", `\.`, `\\`, `\000`, `\255`} {
		for _, size := range []int{254, 255, 256} {
			name := codecName(size, octet)
			want := size <= 255
			for _, s := range []string{name, strings.TrimSuffix(name, ".")} {
				if n, ok := IsDomainName(s); ok != want || ok && n != 4 {
					t.Errorf("IsDomainName(%q, %d octets) = %d, %v", octet, size, n, ok)
				}
			}
			buf := make([]byte, 1024)
			n, err := PackDomainName(name, buf, 0, nil, false)
			if (err == nil) != want || want && n != size {
				t.Errorf("PackDomainName(%q, %d octets) = %d, %v", octet, size, n, err)
			}
			if _, err := new(Msg).SetQuestion(name, TypeA).Pack(); (err == nil) != want {
				t.Errorf("Pack(%q, %d octets) = %v", octet, size, err)
			}
			// A pointer to a previously encoded suffix must not bypass the limit.
			suffix := name[64:]
			m := new(Msg).SetQuestion(suffix, TypeA)
			m.Compress = true
			m.Answer = []RR{&NS{Hdr: RR_Header{Name: suffix, Rrtype: TypeNS, Class: ClassINET}, Ns: name}}
			if _, err := m.Pack(); (err == nil) != want {
				t.Errorf("compressed %q, %d octets: %v", octet, size, err)
			}
		}
		for _, size := range []int{63, 64} {
			label := strings.Repeat(octet, size) + "."
			_, ok := IsDomainName(label)
			_, err := PackDomainName(label, make([]byte, 256), 0, nil, false)
			if ok != (size == 63) || ok != (err == nil) {
				t.Errorf("label %q, %d octets: valid=%v, pack=%v", octet, size, ok, err)
			}
		}
	}
}

func TestCodecOriginLimits(t *testing.T) {
	origin := strings.Repeat("z", 59) + "."
	for _, last := range []string{`\255`, `\255\.`} {
		rel := strings.Repeat(strings.Repeat("a", 63)+".", 3) + last
		for _, line := range []string{rel + " A 192.0.2.1", "@ NS " + rel, "@ HTTPS 1 " + rel} {
			rr, err := NewRR("$ORIGIN " + origin + "\n" + line)
			if (err == nil) != (last == `\255`) {
				t.Errorf("%s: got %v, %v", line, rr, err)
			}
		}
	}
}

func TestCodecDecimalEscapes(t *testing.T) {
	for n := 256; n <= 999; n++ {
		escape := fmt.Sprintf(`\%03d`, n)
		if _, ok := IsDomainName(escape + "."); ok {
			t.Fatalf("IsDomainName accepted %s", escape)
		}
		if _, err := PackDomainName(escape+".", make([]byte, 10), 0, nil, false); err == nil {
			t.Fatalf("packed %s", escape)
		}
	}
	for _, s := range []string{`\256`, `\300`, `\999`} {
		for _, rr := range []RR{
			&TXT{Hdr: RR_Header{Name: ".", Rrtype: TypeTXT}, Txt: []string{s}},
			&URI{Hdr: RR_Header{Name: ".", Rrtype: TypeURI}, Target: s},
			&CAA{Hdr: RR_Header{Name: ".", Rrtype: TypeCAA}, Tag: "issue", Value: s},
		} {
			if _, err := PackRR(rr, make([]byte, 64), 0, nil, false); err == nil {
				t.Errorf("%T packed %s", rr, s)
			}
		}
		for _, prefix := range []string{". NS ", ". TXT ", ". URI 1 2 ", ". CAA 0 issue ", ". SVCB 1 . alpn="} {
			if _, err := NewRR(prefix + s); err == nil {
				t.Errorf("parsed %s%s", prefix, s)
			}
		}
	}
}

// Start with independent wire bytes so a lossy decode can't hide behind a
// matching presentation encoder. All fixtures have the root as owner.
func checkCodecRdata(t *testing.T, typ uint16, data []byte) string {
	t.Helper()
	wire := boundaryWire(OpcodeQuery, 7, typ, ClassINET, data)
	var m Msg
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("unpack %s: %v", TypeToString[typ], err)
	}
	s := m.Answer[0].String()
	parsed, err := NewRR(s)
	if err != nil {
		t.Fatalf("parse %.100q: %v", s, err)
	}
	for _, r := range []RR{m.Answer[0], parsed} {
		m.Answer[0] = r
		if n := m.Len(); n != len(wire) {
			t.Errorf("%T wire length = %d, want %d", r, n, len(wire))
		}
		got, err := m.Pack()
		if err != nil || !bytes.Equal(got, wire) {
			t.Fatalf("%T round trip %.100q: got %d bytes, want %d, err=%v", r, s, len(got), len(wire), err)
		}
	}
	return s
}

func TestCodecOctetStrings(t *testing.T) {
	raw := []byte{'a', '\\', '3', '0', '0', '"', 0, 255, '\\'}
	for _, tc := range []struct {
		typ    uint16
		prefix []byte
	}{
		{TypeCAA, []byte{0, 5, 'i', 's', 's', 'u', 'e'}},
		{TypeURI, []byte{0, 1, 0, 2}},
	} {
		t.Run(TypeToString[tc.typ], func(t *testing.T) {
			s := checkCodecRdata(t, tc.typ, append(tc.prefix, raw...))
			if !strings.HasSuffix(s, `"a\\300\"\000\255\\"`) {
				t.Errorf("escaped value in %q", s)
			}
		})
	}
	for _, size := range []int{1100, 4000, 65535 - 4} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			data := append([]byte{0, 1, 0, 2}, "https://example.org/"...)
			data = append(data, bytes.Repeat([]byte{'a'}, size+4-len(data))...)
			checkCodecRdata(t, TypeURI, data)
		})
	}
	rr := &URI{Hdr: RR_Header{Name: ".", Rrtype: TypeURI}, Target: strings.Repeat("x", 65535-3)}
	if _, err := NewRR(rr.String()); err == nil {
		t.Error("parsed oversized URI")
	}
	if _, err := PackRR(rr, make([]byte, 66000), 0, nil, false); err == nil {
		t.Error("URI RDLENGTH overflow")
	}
}

func TestCodecConcurrentPack(t *testing.T) {
	for _, code := range []int{RcodeBadCookie, 4095, RcodeSuccess} {
		m := new(Msg).SetEdns0(1232, true)
		m.Response, m.Rcode, m.Compress = true, code, true
		opt := m.IsEdns0()
		opt.SetVersion(1)
		if code == RcodeSuccess {
			opt.SetExtendedRcode(RcodeBadCookie)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Go(func() {
				<-start
				var wire []byte
				var err error
				if i%2 == 0 {
					wire, err = m.Pack()
				} else {
					wire, err = m.PackBuffer(make([]byte, 512))
				}
				if err != nil {
					t.Error(err)
					return
				}
				var got Msg
				if err := got.Unpack(wire); err != nil || got.Rcode != code || got.IsEdns0() == nil || !got.IsEdns0().Do() || got.IsEdns0().Version() != 1 {
					t.Errorf("wire %x, want rcode %d, version 1 and DO: %v", wire, code, err)
				}
			})
		}
		close(start)
		wg.Wait()
		if opt.ExtendedRcode() != code&0xff0 || !opt.Do() || opt.Version() != 1 {
			t.Errorf("after Pack: OPT TTL = %#x, rcode = %d", opt.Hdr.Ttl, code)
		}
	}
}

// Read-only use of a reply must not race with the Pack that stores its
// extended RCODE.
func TestCodecPackConcurrentRead(t *testing.T) {
	for name, read := range map[string]func(*Msg, *OPT){
		"Copy":          func(m *Msg, _ *OPT) { _ = m.Copy() },
		"String":        func(m *Msg, _ *OPT) { _ = m.String() },
		"ExtendedRcode": func(_ *Msg, opt *OPT) { _ = opt.ExtendedRcode() },
		"Version":       func(_ *Msg, opt *OPT) { _ = opt.Version() },
		"Do":            func(_ *Msg, opt *OPT) { _ = opt.Do() },
		"Co":            func(_ *Msg, opt *OPT) { _ = opt.Co() },
		"Z":             func(_ *Msg, opt *OPT) { _ = opt.Z() },
	} {
		t.Run(name, func(t *testing.T) {
			// Each round needs a fresh reply: only its first Pack writes.
			for range 100 {
				m := new(Msg).SetEdns0(1232, true)
				m.Response, m.Rcode = true, RcodeBadCookie
				opt := m.IsEdns0()
				var wg sync.WaitGroup
				wg.Go(func() { _, _ = m.Pack() })
				wg.Go(func() { read(m, opt) })
				wg.Wait()
			}
		})
	}
}

func TestCodecIPv4(t *testing.T) {
	for _, ip := range []net.IP{{192, 0, 2, 1}, net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1"), nil} {
		r := &A{Hdr: RR_Header{Name: ".", Rrtype: TypeA, Class: ClassINET}, A: ip}
		buf := bytes.Repeat([]byte{0xab}, 64)
		n, err := PackRR(r, buf, 0, nil, false)
		switch {
		case len(ip) == 0:
			if n != 11 || err != nil {
				t.Errorf("empty A: %d, %v", n, err)
			}
		case ip.To4() == nil:
			if err == nil {
				t.Errorf("packed %s as A: %x", ip, buf[11:n])
			}
		case err != nil || !bytes.Equal(buf[11:n], []byte{192, 0, 2, 1}):
			t.Errorf("IPv4 %s: %x, %v", ip, buf[11:n], err)
		}
	}
}

func TestCodecHeaderRanges(t *testing.T) {
	for _, opcode := range []int{-1, 0, 15, 16, 32} {
		m := new(Msg)
		m.Opcode = opcode
		wire, err := m.PackBuffer(nil)
		if (err == nil) != (opcode >= 0 && opcode <= 15) || err == nil && wire[2] != byte(opcode<<3) {
			t.Errorf("opcode %d: %x, %v", opcode, wire, err)
		}
	}
	for _, code := range []int{-1, 15, 16, 4095, 4096} {
		m := new(Msg)
		m.Rcode = code
		if _, err := m.Pack(); (err == nil) != (code >= 0 && code <= 15) {
			t.Errorf("rcode %d without OPT: %v", code, err)
		}
		if _, err := m.SetEdns0(1232, false).Pack(); (err == nil) != (code >= 0 && code <= 4095) {
			t.Errorf("rcode %d with OPT: %v", code, err)
		}
	}
}

func TestCodecEmptyTXT(t *testing.T) {
	for _, txt := range [][]string{nil, {}, {""}} {
		r := &TXT{Hdr: RR_Header{Name: ".", Rrtype: TypeTXT, Class: ClassINET}, Txt: txt}
		m := &Msg{Answer: []RR{r, r}}
		wire, err := m.Pack()
		if err != nil || len(wire) != headerSize+24 || m.Len() != len(wire) || Len(r) != 12 {
			t.Errorf("TXT %#v: wire=%x, Len=%d, err=%v", txt, wire, m.Len(), err)
			continue
		}
		for _, off := range []int{headerSize, headerSize + 12} {
			if !bytes.Equal(wire[off+9:off+12], []byte{0, 1, 0}) {
				t.Errorf("expected a single empty character-string in %x", wire)
			}
		}
	}
	// RFC 2136 §§2.4 and 2.5 distinguish prerequisites and RRset
	// deletions from the deletion of a particular value.
	for _, tc := range []struct {
		count int
		class uint16
		want  []byte
	}{
		{7, ClassANY, nil}, {7, ClassNONE, nil}, {9, ClassANY, nil}, {9, ClassNONE, []byte{0}},
	} {
		m := new(Msg).SetUpdate(".")
		m.Id = 0
		rr := &TXT{Hdr: RR_Header{Name: ".", Rrtype: TypeTXT, Class: tc.class}}
		if tc.count == 7 {
			m.Answer = []RR{rr}
		} else {
			m.Ns = []RR{rr}
		}
		got, err := m.Pack()
		if err != nil || !bytes.Equal(got, boundaryWire(OpcodeUpdate, tc.count, TypeTXT, tc.class, tc.want)) {
			t.Errorf("UPDATE class %d, section %d: %x, %v", tc.class, tc.count, got, err)
		}
	}
}

func TestCodecSvcParams(t *testing.T) {
	// An empty value must not consume the next line.
	z := NewZoneParser(strings.NewReader(". 60 IN SVCB 1 . key667=\n. A 192.0.2.1\n"), ".", "")
	r, ok := z.Next()
	if !ok || !strings.HasSuffix(r.String(), `key667=""`) {
		t.Errorf("empty generic key: %v, %v", r, z.Err())
	}
	if next, ok := z.Next(); !ok || next.Header().Rrtype != TypeA {
		t.Errorf("missing next record: %v, %v", next, z.Err())
	}
	for _, typ := range []string{"SVCB", "HTTPS"} {
		r, err := NewRR("example. " + typ + " 1 example. key667=")
		if err != nil {
			t.Fatal(err)
		}
		m := new(Msg).SetQuestion("example.", r.Header().Rrtype)
		m.Answer, m.Compress = []RR{r}, true
		wire, err := m.Pack()
		// Owner compression is allowed. TargetName must remain literal.
		if err != nil || !bytes.HasSuffix(wire, []byte("\x00\x0f\x00\x01\x07example\x00\x02\x9b\x00\x00")) {
			t.Errorf("%s compressed target or lost empty value: %x, %v", typ, wire, err)
		}
	}
	for _, param := range []string{
		"mandatory=foo", "mandatory=alpn,foo", "mandatory=key65535",
		"mandatory=", "mandatory=alpn,", "mandatory=mandatory", "mandatory=alpn,alpn",
		"alpn=", `alpn=""`, "alpn=h2,,h3", "alpn=" + strings.Repeat("x", 256), `alpn=h\300`,
	} {
		if _, err := NewRR(". HTTPS 1 . " + param); err == nil {
			t.Errorf("accepted %q", param)
		}
	}
	for _, codes := range [][]SVCBKey{nil, {SVCB_MANDATORY}, {svcb_RESERVED}, {SVCB_ALPN, SVCB_ALPN}} {
		if _, err := (&SVCBMandatory{Code: codes}).pack(); err == nil {
			t.Errorf("packed invalid mandatory codes %v", codes)
		}
	}
	for _, ids := range [][]string{nil, {""}, {"h2", ""}, {strings.Repeat("a", 256)}} {
		r := &SVCB{Hdr: RR_Header{Name: ".", Rrtype: TypeSVCB}, Priority: 1, Target: ".", Value: []SVCBKeyValue{&SVCBAlpn{Alpn: ids}}}
		if _, err := PackRR(r, make([]byte, 512), 0, nil, false); err == nil {
			t.Errorf("packed alpn %q", ids)
		}
	}
	for _, typ := range []uint16{TypeSVCB, TypeHTTPS} {
		for _, data := range [][]byte{
			{0, 1, 0xc0, 12}, {0, 1, 1, 'a', 0xc0, 12}, // RFC 9460 §2.2
			{0, 1, 0, 0, 1, 0, 0}, {0, 1, 0, 0, 1, 0, 1, 0}, {0, 1, 0, 0, 1, 0, 4, 2, 'h', '2', 0}, // §7.1.1
			{0, 1, 0, 0, 0, 0, 2, 255, 255}, // §8
		} {
			if err := new(Msg).Unpack(boundaryWire(OpcodeQuery, 7, typ, ClassINET, data)); err == nil {
				t.Errorf("%s accepted %x", TypeToString[typ], data)
			}
		}
		checkCodecRdata(t, typ, []byte{0, 1, 1, 0xc0, 0, 0, 1, 0, 3, 2, 'h', '2', 2, 155, 0, 0})
	}
}

func TestCodecAPL(t *testing.T) {
	// RFC 3123 §§4.1–4.2. An empty AFDPART still has a four-octet header.
	data := []byte{0, 1, 0, 0, 0, 2, 0, 0x80, 0, 1, 24, 3, 192, 0, 2, 0, 2, 0, 0}
	if s := checkCodecRdata(t, TypeAPL, data); !strings.HasSuffix(s, "1:0.0.0.0/0 !2:::/0 1:192.0.2.0/24 2:::/0") {
		t.Error(s)
	}
	for _, data := range [][]byte{{0, 1, 0, 1, 1}, {0, 2, 0, 0x81, 1}, {0, 1, 7, 1, 3}} {
		if err := new(Msg).Unpack(boundaryWire(OpcodeQuery, 7, TypeAPL, ClassINET, data)); err == nil {
			t.Errorf("accepted APL with bits outside prefix: %x", data)
		}
	}
}

func TestCodecQuotedFields(t *testing.T) {
	for _, tc := range []struct {
		typ  uint16
		data []byte
		want string
	}{
		{TypeX25, []byte{4, 'a', ' ', '"', '\\'}, `"a \"\\"`},
		{TypeGPOS, []byte{3, '1', ' ', '2', 1, '"', 1, '\\'}, `"1 2" "\"" "\\"`},
		{TypeGPOS, []byte{1, '1', 1, '2', 1, '3'}, `"1" "2" "3"`},
	} {
		t.Run(TypeToString[tc.typ], func(t *testing.T) {
			if s := checkCodecRdata(t, tc.typ, tc.data); !strings.HasSuffix(s, tc.want) {
				t.Errorf("%q, want suffix %q", s, tc.want)
			}
		})
	}
}

func TestCodecAMTRELAYCopy(t *testing.T) {
	r := testRR(". AMTRELAY 1 1 1 192.0.2.1").(*AMTRELAY)
	c := Copy(r).(*AMTRELAY)
	c.GatewayAddr[len(c.GatewayAddr)-1] = 2
	if r.GatewayAddr.String() != "192.0.2.1" {
		t.Error("copied relay aliases the original address")
	}
}

func TestCodecAMTRELAYDistinct(t *testing.T) {
	for _, pair := range [][2]string{
		{"1 192.0.2.1", "1 192.0.2.2"},
		{"2 2001:db8::1", "2 2001:db8::2"},
		{"3 a.example.", "3 b.example."},
	} {
		a := testRR(". AMTRELAY 1 1 " + pair[0])
		b := testRR(". AMTRELAY 1 1 " + pair[1])
		if IsDuplicate(a, b) {
			t.Errorf("distinct relays compare equal: %v and %v", a, b)
		}
	}
}

func TestCodecAMTRELAY(t *testing.T) {
	// RFC 8777 §§4.2.2–4.2.4 and §5 (Verified Erratum 6688).
	// The IPv6 and domain examples use the corrections in Erratum 6218.
	for typ, tc := range []struct {
		text string
		wire []byte
	}{
		{".", nil},
		{"192.0.2.1", []byte{192, 0, 2, 1}},
		{"2001:db8::15", []byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15}},
		{"amtrelays.example.com.", []byte("\x09amtrelays\x07example\x03com\x00")},
	} {
		for d := range 2 {
			want := fmt.Sprintf("128 %d %d %s", d, typ, tc.text)
			t.Run(want, func(t *testing.T) {
				data := append([]byte{128, byte(d<<7 | typ)}, tc.wire...)
				rr, err := NewRR(". AMTRELAY " + want)
				if err != nil {
					t.Fatal(err)
				}
				if got := Len(rr); got != 11+len(data) {
					t.Errorf("Len = %d, want %d", got, 11+len(data))
				}
				if s := checkCodecRdata(t, TypeAMTRELAY, data); !strings.HasSuffix(s, want) {
					t.Errorf("%q, want suffix %q", s, want)
				}
			})
		}
	}
	for _, fields := range []string{"2 1 192.0.2.1", "0 129 192.0.2.1", "1 4 .", "0 127 ."} {
		if _, err := NewRR(". AMTRELAY 1 " + fields); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
	for _, data := range [][]byte{{1, 3, 0xc0, 12}, {1, 0x83, 0xc0, 12}, {1, 4}} {
		if err := new(Msg).Unpack(boundaryWire(OpcodeQuery, 7, TypeAMTRELAY, ClassINET, data)); err == nil {
			t.Errorf("accepted relay %x", data)
		}
	}
	for _, typ := range []uint8{0x81, 0x82, 0x83, 4, 0xff} {
		r := &AMTRELAY{Hdr: RR_Header{Name: ".", Rrtype: TypeAMTRELAY}, GatewayType: typ}
		if _, err := PackRR(r, make([]byte, 64), 0, nil, false); err == nil {
			t.Errorf("packed missing or unknown relay %#x", typ)
		}
	}
}

func FuzzCodecHardening(f *testing.F) {
	for _, name := range []string{codecName(255, "x"), codecName(256, "x"), codecName(255, `\255`), `\300.`, `é\`} {
		f.Add(TypeNS, []byte(name))
	}
	f.Add(TypeURI, append([]byte{0, 1, 0, 1}, bytes.Repeat([]byte{'a'}, 1100)...))
	f.Add(TypeCAA, []byte("\x00\x05issue\\300\""))
	f.Add(TypeSVCB, []byte{0, 1, 0xc0, 12})
	f.Add(TypeHTTPS, []byte{0, 1, 0, 0, 1, 0, 1, 0})
	f.Add(TypeAPL, []byte{0, 1, 0, 0})
	f.Add(TypeX25, []byte{2, ' ', '\\'})
	f.Add(TypeGPOS, []byte{1, '1', 1, '"', 1, '\\'})
	f.Add(TypeAMTRELAY, []byte{1, 0x81, 192, 0, 2, 1})
	f.Fuzz(func(t *testing.T, typ uint16, data []byte) {
		if len(data) > 65535 {
			return
		}
		switch typ {
		case TypeNS:
			if len(data) == 0 {
				return
			}
			name := Fqdn(string(data))
			_, ok := IsDomainName(string(data))
			buf := make([]byte, 1024)
			n, err := PackDomainName(name, buf, 0, nil, false)
			if ok != (err == nil) || err == nil && n > 255 {
				t.Fatalf("validation=%v, packed=%d, err=%v", ok, n, err)
			}
			if err == nil {
				if _, end, err := UnpackDomainName(buf[:n], 0); err != nil || end != n {
					t.Fatalf("unpack name: %d, %v", end, err)
				}
			}
			return
		case TypeURI, TypeCAA, TypeSVCB, TypeHTTPS, TypeAPL, TypeX25, TypeGPOS, TypeAMTRELAY:
		default:
			return
		}
		wire := boundaryWire(OpcodeQuery, 7, typ, ClassINET, data)
		var m Msg
		if m.Unpack(wire) != nil {
			return
		}
		got, err := m.Pack()
		if err != nil || !bytes.Equal(got, wire) {
			t.Fatalf("%s changed on repack: %v", TypeToString[typ], err)
		}
		if err := new(Msg).Unpack(got); err != nil {
			t.Fatalf("reparse %s: %v", TypeToString[typ], err)
		}
	})
}
