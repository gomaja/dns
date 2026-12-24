package dns

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The fixtures are wire RDATA, independent of the generated packers. Each
// shorter complete encoding ends at one of the listed offsets. For an
// opaque final field, the codec checks presence, not algorithm-specific
// contents (e.g. whether a signature verifies).
type boundaryFixture struct {
	data  []byte
	short []int
}

func boundaryFixtures(tb testing.TB) map[uint16]boundaryFixture {
	tb.Helper()
	fixed := func(s string, short ...int) boundaryFixture {
		data, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
		if err != nil {
			tb.Fatal(err)
		}
		return boundaryFixture{data, short}
	}
	tail := func(s string, min int) boundaryFixture {
		f := fixed(s)
		for n := min; n < len(f.data); n++ {
			f.short = append(f.short, n)
		}
		return f
	}

	const name = "016100" // a.
	const addr = "c0000201"
	const bitmap = "0006400000000003" // A, RRSIG, NSEC
	key := strings.Repeat("12", 32)
	sig := tail("0001 0f 01 0000003c 70000000 60000000 0001 "+name+strings.Repeat("34", 64), 22)
	ds := tail("0001 0f 02 "+key, 5)
	tlsa := tail("030101"+key, 4)
	svc := fixed("0001 "+name+" 0003 0002 01bb", 5)
	txt := fixed("00 0161", 1) // RFC 1035 §3.3.14: one or more character-strings
	return map[uint16]boundaryFixture{
		TypeA:          fixed(addr),
		TypeAAAA:       fixed("20010db8000000000000000000000001"),
		TypeAFSDB:      fixed("0001" + name),
		TypeAMTRELAY:   fixed("0a01" + addr),
		TypeANY:        fixed(""),
		TypeAPL:        fixed("0001 18 03 c00002", 0), // RFC 3123 §6
		TypeAVC:        txt,
		TypeCAA:        tail("00 056973737565 3b", 7), // RFC 8659 §4.1
		TypeCDNSKEY:    fixed("0000 03 00 00"),        // RFC 8078 §4, Erratum 5049
		TypeCDS:        fixed("0000 00 00 00"),
		TypeCERT:       tail("0001 0001 0f 3000", 6),
		TypeCNAME:      fixed(name),
		TypeCSYNC:      fixed("00000001 0000 000160", 6),
		TypeDHCID:      tail("000101"+key, 1),
		TypeDLV:        ds,
		TypeDNAME:      fixed(name),
		TypeDNSKEY:     tail("0101 03 0f "+key, 5),
		TypeDS:         ds,
		TypeEID:        tail("0102", 1),
		TypeEUI48:      fixed("001122334455"),
		TypeEUI64:      fixed("0011223344556677"),
		TypeGID:        fixed("00000000"),
		TypeGPOS:       fixed("0131 0132 0133"),
		TypeHINFO:      fixed("0178 0179"),
		TypeHIP:        fixed("10 03 0040 "+strings.Repeat("11", 16)+key+key+name, 84),
		TypeHTTPS:      svc,
		TypeIPSECKEY:   tail("0a 01 02 "+addr+" 0301000101", 8),
		TypeISDN:       fixed("03313233 0134", 4), // RFC 1183 §3.2
		TypeKEY:        tail("0000 03 0f "+key, 5),
		TypeKX:         fixed("000a" + name),
		TypeL32:        fixed("0001" + addr),
		TypeL64:        fixed("0001 20010db800000001"),
		TypeLOC:        fixed("00121613 80000000 80000000 00989680"),
		TypeLP:         fixed("0001" + name),
		TypeMB:         fixed(name),
		TypeMD:         fixed(name),
		TypeMF:         fixed(name),
		TypeMG:         fixed(name),
		TypeMINFO:      fixed(name + name),
		TypeMR:         fixed(name),
		TypeMX:         fixed("000a" + name),
		TypeNAPTR:      fixed("0001 0002 0173 00 00 " + name),
		TypeNID:        fixed("0001 0011223344556677"),
		TypeNIMLOC:     tail("0102", 1),
		TypeNINFO:      txt,
		TypeNS:         fixed(name),
		TypeNSAPPTR:    fixed(name),
		TypeNSEC:       fixed(name + bitmap),                                            // RFC 4034 §4.1.2
		TypeNSEC3:      fixed("01000000 01ab 14"+strings.Repeat("12", 20)+"000140", 27), // RFC 6840 §6.4
		TypeNSEC3PARAM: fixed("01000000 01ab"),
		TypeNULL:       tail("abcd", 0), // RFC 1035 §3.3.10
		TypeNXNAME:     fixed(""),
		TypeNXT:        fixed(name + bitmap),
		TypeOPENPGPKEY: tail("c60101", 1),
		TypeOPT:        fixed("000c 0002 0000", 0), // RFC 6891 §6.1.2
		TypePTR:        fixed(name),
		TypePX:         fixed("0001" + name + name),
		TypeRESINFO:    fixed("08716e616d656d696e"),
		TypeRKEY:       tail("0000 03 0f "+key, 5),
		TypeRP:         fixed(name + name),
		TypeRRSIG:      sig,
		TypeRT:         fixed("0001" + name),
		TypeSIG:        sig,
		TypeSMIMEA:     tlsa,
		TypeSOA:        fixed(name + name + " 00000001 00000002 00000003 00000004 00000005"),
		TypeSPF:        fixed("06763d73706631"),
		TypeSRV:        fixed("0001 0002 01bb " + name),
		TypeSSHFP:      tail("04 02 "+key, 3),
		TypeSVCB:       svc,
		TypeTA:         ds,
		TypeTALINK:     fixed(name + name),
		TypeTKEY:       fixed(name + " 00000000 00000001 0003 0000 0002 0102 0000"),
		TypeTLSA:       tlsa,
		TypeTSIG:       fixed("0b686d61632d73686132353600 000000000001 012c 0020 " + key + " 0001 0000 0000"),
		TypeTXT:        fixed("00 0161", 0, 1), // RFC 6763 §6.1
		TypeUID:        fixed("00000001"),
		TypeUINFO:      fixed("0161"),
		TypeURI:        tail("0001 0002 68747470733a2f2f612f", 5),
		TypeX25:        fixed("03313233"),
		TypeZONEMD:     fixed("00000001 01 01 " + strings.Repeat("12", 48)), // RFC 8976 §§2.2.3–2.2.4
	}
}

// A root SOA question followed by one root-owned RR. count indexes the low
// byte of ANCOUNT, NSCOUNT or ARCOUNT (RFC 1035 §4.1).
const boundaryRR = headerSize + 5

func boundaryWire(opcode, count int, typ, class uint16, data []byte) []byte {
	wire := make([]byte, boundaryRR+11+len(data))
	wire[2] = byte(opcode << 3)
	wire[5], wire[count] = 1, 1
	wire[14], wire[16] = byte(TypeSOA), ClassINET
	rr := wire[boundaryRR:]
	binary.BigEndian.PutUint16(rr[1:], typ)
	binary.BigEndian.PutUint16(rr[3:], class)
	binary.BigEndian.PutUint16(rr[9:], uint16(len(data)))
	copy(rr[11:], data)
	return wire
}

func TestRdataBoundaries(t *testing.T) {
	fixtures := boundaryFixtures(t)
	var prefixes, accepted int
	for typ := range TypeToRR {
		t.Run(Type(typ).String(), func(t *testing.T) {
			f, ok := fixtures[typ]
			if !ok {
				t.Fatal("missing wire fixture")
			}
			prefixes += len(f.data)
			t.Logf("%d strict prefixes, %d shorter encodings", len(f.data), len(f.short))
			for n := 0; n <= len(f.data); n++ {
				wire := boundaryWire(OpcodeQuery, 7, typ, ClassINET, f.data[:n])
				var m Msg
				err := m.Unpack(wire)
				if n < len(f.data) && !slices.Contains(f.short, n) {
					if err == nil {
						t.Errorf("accepted truncated RDATA at %d/%d", n, len(f.data))
					}
					continue
				}
				if err != nil {
					t.Errorf("rejected complete RDATA at %d/%d: %v", n, len(f.data), err)
					continue
				}
				if n < len(f.data) {
					accepted++
				}
				if typ == TypeTXT && n == 0 {
					// Accept empty DNS-SD input (RFC 6763 §6.1), but emit
					// one empty character-string (RFC 1035 §3.3.14).
					wire = boundaryWire(OpcodeQuery, 7, TypeTXT, ClassINET, []byte{0})
				}
				out, err := m.Pack()
				if err != nil {
					t.Errorf("repack %d: %v", n, err)
				} else if err := new(Msg).Unpack(out); err != nil {
					t.Errorf("re-unpack %d: %v", n, err)
				} else if !bytes.Equal(out, wire) {
					t.Errorf("prefix %d changed on repack: %x, want %x", n, out, wire)
				}
			}
		})
	}
	t.Logf("%d types, %d strict prefixes, %d shorter encodings accepted", len(TypeToRR), prefixes, accepted)
}

func TestUpdateRdataRoundTrip(t *testing.T) {
	fixtures := boundaryFixtures(t)
	var metas, deletes int
	for typ, newRR := range TypeToRR {
		t.Run(Type(typ).String(), func(t *testing.T) {
			check := func(m *Msg, count int, typ, class uint16, data []byte) {
				t.Helper()
				want := boundaryWire(OpcodeUpdate, count, typ, class, data)
				for i := range 2 {
					if len(data) == 0 && m.Len() != len(want) {
						t.Errorf("meta length %d, want %d", m.Len(), len(want))
					}
					out, err := m.Pack()
					if err != nil || !bytes.Equal(out, want) {
						t.Errorf("section %d class %d pack %d: got %x (%v), want %x", count, class, i, out, err, want)
						return
					}
					m = new(Msg)
					if err := m.Unpack(out); err != nil {
						t.Errorf("unpack %d: %v", i, err)
						return
					}
				}
			}
			r := newRR()
			*r.Header() = RR_Header{Name: ".", Rrtype: typ}
			for _, tc := range []struct {
				add        func(*Msg, []RR)
				count      int
				typ, class uint16
			}{
				{(*Msg).NameUsed, 7, TypeANY, ClassANY},
				{(*Msg).NameNotUsed, 7, TypeANY, ClassNONE},
				{(*Msg).RRsetUsed, 7, typ, ClassANY},
				{(*Msg).RRsetNotUsed, 7, typ, ClassNONE},
				{(*Msg).RemoveName, 9, TypeANY, ClassANY},
				{(*Msg).RemoveRRset, 9, typ, ClassANY},
			} {
				m := new(Msg).SetUpdate(".")
				m.Id = 0
				tc.add(m, []RR{r})
				check(m, tc.count, tc.typ, tc.class, nil)
				metas++
			}

			// A caller can also construct a typed, header-only record.
			for _, class := range []uint16{ClassANY, ClassNONE} {
				r.Header().Class = class
				m := new(Msg).SetUpdate(".")
				m.Id = 0
				m.Answer = []RR{r}
				check(m, 7, typ, class, nil)
				metas++
				if class != ClassANY {
					continue // PackRR cannot tell §2.4.3 from §2.5.4.
				}
				buf := make([]byte, 512)
				n, err := PackRR(r, buf, 0, nil, false)
				if err != nil || n != 11 || binary.BigEndian.Uint16(buf[9:]) != 0 {
					t.Errorf("PackRR class %d: length %d, err %v", class, n, err)
				}
			}

			// RFC 2136 §2.5.4. Simulate a newly constructed RR with no
			// cached Rdlength. Even four zero octets (GID) are data.
			data := fixtures[typ].data
			if len(data) == 0 { // ANY and NXNAME carry no data.
				return
			}
			wire := boundaryWire(OpcodeQuery, 7, typ, ClassINET, data)
			rr, _, err := UnpackRR(wire, boundaryRR)
			if err != nil {
				t.Fatal(err)
			}
			rr.Header().Rdlength = 0
			m := new(Msg).SetUpdate(".")
			m.Id = 0
			m.Remove([]RR{rr})
			check(m, 9, typ, ClassNONE, data)
			deletes++

			// A standalone RR with the actual wire length is unambiguous,
			// including for a zero-valued fixed-width field.
			rr = m.Ns[0]
			rr.Header().Rdlength = uint16(len(data))
			buf := make([]byte, len(wire))
			end, err := PackRR(rr, buf, boundaryRR, nil, false)
			if err != nil || end != len(wire) || !bytes.Equal(buf[boundaryRR+9:], wire[boundaryRR+9:]) {
				t.Errorf("PackRR changed specific delete: %x (%v)", buf[boundaryRR:], err)
			}
		})
	}
	t.Logf("%d types, %d meta cases, %d specific deletes", len(TypeToRR), metas, deletes)
}

func TestRdataBoundaryBeforeNextRR(t *testing.T) {
	// The next owner name must not complete the first SRV's missing Target.
	wire := boundaryWire(OpcodeQuery, 7, TypeSRV, ClassINET, make([]byte, 6))
	end := len(wire)
	wire[7] = 2
	wire = append(wire, boundaryWire(OpcodeQuery, 7, TypeA, ClassINET, []byte{192, 0, 2, 1})[boundaryRR:]...)
	if err := new(Msg).Unpack(wire); !errors.Is(err, ErrRdata) {
		t.Fatalf("missing target: got %v, want ErrRdata", err)
	}
	rr, off, err := UnpackRR(wire, boundaryRR)
	if err != nil || off != end {
		t.Fatalf("UnpackRR ended at %d, want %d: %v", off, end, err)
	}
	if _, off, err := UnpackRRWithHeader(*rr.Header(), wire, boundaryRR+11); err != nil || off != end {
		t.Fatalf("UnpackRRWithHeader ended at %d, want %d: %v", off, end, err)
	}
}

func TestRdataAdditionalANY(t *testing.T) {
	fixtures := boundaryFixtures(t)
	for _, typ := range []uint16{TypeSIG, TypeTSIG, TypeTKEY} {
		wire := boundaryWire(OpcodeUpdate, 11, typ, ClassANY, fixtures[typ].data)
		var m Msg
		if err := m.Unpack(wire); err != nil {
			t.Fatal(err)
		}
		rr := m.Extra[0]
		rr.Header().Rdlength = 0
		if out, err := m.Pack(); err != nil || !bytes.Equal(out, wire) {
			t.Errorf("lost %s data in additional section: %x (%v)", Type(typ), out, err)
		}
		buf := make([]byte, len(wire))
		n, err := PackRR(rr, buf, boundaryRR, nil, false)
		if err != nil || n != len(wire) || !bytes.Equal(buf[boundaryRR:], wire[boundaryRR:]) {
			t.Errorf("lost %s data in PackRR: %x (%v)", Type(typ), buf[boundaryRR:], err)
		}
	}
}

func TestRdataUpdateScope(t *testing.T) {
	for _, tc := range []struct {
		opcode, count int
		class         uint16
		ttl           byte
		data          []byte
	}{
		{OpcodeQuery, 7, ClassANY, 0, nil},
		{OpcodeQuery, 9, ClassNONE, 0, nil},
		{OpcodeQuery, 7, ClassINET, 255, nil},
		{OpcodeUpdate, 7, ClassINET, 0, nil},
		{OpcodeUpdate, 9, ClassNONE, 0, nil},
		{OpcodeUpdate, 11, ClassANY, 0, nil},
		{OpcodeUpdate, 11, ClassNONE, 0, nil},
		{OpcodeUpdate, 7, ClassNONE, 1, nil},
		{OpcodeUpdate, 9, ClassANY, 1, nil},
		{OpcodeUpdate, 7, ClassANY, 0, []byte{0, 1}},
		{OpcodeUpdate, 9, ClassNONE, 0, []byte{0, 1, 0, 2}},
	} {
		wire := boundaryWire(tc.opcode, tc.count, TypeSRV, tc.class, tc.data)
		wire[boundaryRR+8] = tc.ttl
		if err := new(Msg).Unpack(wire); err == nil {
			t.Errorf("accepted incomplete SRV: %+v", tc)
		}
		if _, _, err := UnpackRR(wire, boundaryRR); err != nil {
			t.Errorf("single RR: %+v: %v", tc, err)
		}
	}
}

func TestRdataConditionalFields(t *testing.T) {
	for _, tc := range []struct {
		typ  uint16
		data []byte
		ok   bool
	}{
		{TypeAMTRELAY, []byte{1, 0}, true},
		{TypeAMTRELAY, []byte{1, 0x80}, true},
		{TypeAMTRELAY, []byte{1, 0x81}, false},
		{TypeIPSECKEY, []byte{1, 0, 0}, true},
		{TypeIPSECKEY, []byte{1, 0, 2}, false},
		{TypeIPSECKEY, []byte{1, 1, 0}, false},
		{TypeIPSECKEY, []byte{1, 1, 0, 192, 0, 2, 1}, true},
		{TypeCAA, []byte{0, 0}, false},
		{TypeNSEC3PARAM, []byte{1, 0, 0, 0, 0}, true},
		{TypeNSEC3, []byte{1, 0, 0, 0, 0}, false},
		{TypeNSEC3, []byte{1, 0, 0, 0, 0, 0}, false},
		{TypeTKEY, make([]byte, 17), true},
		{TypeTSIG, make([]byte, 17), true},
		{TypeNSEC, []byte{0, 0, 1, 0}, false}, // no types survive repacking
		{TypeNXT, []byte{0, 0, 1, 0}, false},
		{TypeHIP, []byte{0, 2, 0, 0}, false},
		{TypeZONEMD, append([]byte{0, 0, 0, 1, 1, 2}, make([]byte, 63)...), false},
		{TypeZONEMD, append([]byte{0, 0, 0, 1, 1, 240}, make([]byte, 12)...), true},
		{TypeZONEMD, append([]byte{0, 0, 0, 1, 1, 240}, make([]byte, 11)...), false},
		{65280, nil, true}, // RFC 3597 §3, unknown RDATA
	} {
		wire := boundaryWire(OpcodeQuery, 7, tc.typ, ClassINET, tc.data)
		var m Msg
		if err := m.Unpack(wire); (err == nil) != tc.ok {
			t.Errorf("%s %x: got %v, want success %t", Type(tc.typ), tc.data, err, tc.ok)
		} else if tc.ok {
			if out, err := m.Pack(); err != nil || !bytes.Equal(out, wire) {
				t.Errorf("%s %x: repacked as %x (%v)", Type(tc.typ), tc.data, out, err)
			}
		}
	}
}

func FuzzRdataRoundTrip(f *testing.F) {
	f.Add(boundaryWire(OpcodeQuery, 7, TypeTXT, ClassINET, nil))
	for typ, fixture := range boundaryFixtures(f) {
		f.Add(boundaryWire(OpcodeQuery, 7, typ, ClassINET, fixture.data))
		f.Add(boundaryWire(OpcodeUpdate, 7, typ, ClassNONE, nil))
		f.Add(boundaryWire(OpcodeUpdate, 9, typ, ClassANY, nil))
		f.Add(boundaryWire(OpcodeUpdate, 9, typ, ClassNONE, fixture.data))
	}
	f.Fuzz(func(t *testing.T, wire []byte) {
		var m, next Msg
		if err := m.Unpack(wire); err != nil {
			return
		}
		out, err := m.Pack()
		if err != nil {
			if errors.Is(err, ErrRdata) && m.Len() > MaxMsgSize {
				return
			}
			t.Fatalf("repack: %v", err)
		}
		if err := next.Unpack(out); err != nil {
			t.Fatalf("re-unpack: %v", err)
		}
		answer, authority := m.rrSections()
		for i, before := range [][]RR{m.Answer, m.Ns, m.Extra} {
			section := [...]rrSection{answer, authority, ordinaryRR}[i]
			after := [][]RR{next.Answer, next.Ns, next.Extra}[i]
			if len(before) != len(after) {
				t.Fatalf("section %d changed size", i)
			}
			for j, rr := range before {
				h := rr.Header()
				if h.Rrtype == TypeTXT && noRdata(*h) && !section.meta(h) {
					if txt := after[j].(*TXT); txt.Hdr.Rdlength != 1 || len(txt.Txt) != 1 || txt.Txt[0] != "" {
						t.Fatalf("section %d RR %d missing empty TXT string", i, j)
					}
					continue
				}
				if noRdata(*h) != noRdata(*after[j].Header()) {
					t.Fatalf("section %d RR %d changed RDATA presence", i, j)
				}
			}
		}
	})
}

type boundaryPrivateU32 [4]byte

func (*boundaryPrivateU32) String() string               { return "" }
func (*boundaryPrivateU32) Parse([]string) error         { return nil }
func (d *boundaryPrivateU32) Pack(b []byte) (int, error) { return copy(b, d[:]), nil }
func (d *boundaryPrivateU32) Unpack(b []byte) (int, error) {
	return copy(d[:], b), nil
}
func (d *boundaryPrivateU32) Copy(x PrivateRdata) error { *x.(*boundaryPrivateU32) = *d; return nil }
func (*boundaryPrivateU32) Len() int                    { return 4 }

func TestRdataBoundaryRegressions(t *testing.T) {
	// 1. Zero-length TXT must unpack (RFC 6763 §6.1).
	wire := []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 'a', 0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 0}
	if err := new(Msg).Unpack(wire); err != nil {
		t.Errorf("zero-length TXT rejected: %v", err)
	}

	// 2. Standalone PackRR must preserve all-zero RDATA for ClassNONE (RFC 2136 §2.5.4).
	rr := &EUI48{Hdr: RR_Header{Name: ".", Rrtype: TypeEUI48, Class: ClassNONE}}
	n, err := PackRR(rr, make([]byte, 64), 0, nil, false)
	if err != nil || n-11 != 6 {
		t.Errorf("PackRR ClassNONE EUI48: rdlength=%d err=%v, want 6", n-11, err)
	}

	// 3. TsigVerify must reject a TSIG truncated after the MAC (RFC 8945 §5.2).
	m := new(Msg).SetQuestion("a.", TypeSOA)
	m.Id = 0
	m.SetTsig("k.", HmacSHA256, 300, time.Now().Unix())
	signed, _, err := TsigGenerate(m, "c2VjcmV0", "", false)
	if err != nil {
		t.Fatal(err)
	}
	cut := bytes.Clone(signed[:len(signed)-6])
	binary.BigEndian.PutUint16(cut[30:], uint16(len(cut)-32))
	if err := TsigVerify(cut, "c2VjcmV0", "", false); err == nil {
		t.Error("TsigVerify accepted TSIG truncated after MAC")
	}

	// 4. Registered PrivateRR meta records must preserve RDLENGTH=0 on repack.
	const privType = 65400
	PrivateHandle("U32TEST", privType, func() PrivateRdata { return new(boundaryPrivateU32) })
	t.Cleanup(func() { PrivateHandleRemove(privType) })
	upd := new(Msg).SetUpdate("a.")
	upd.Ns = []RR{&ANY{Hdr: RR_Header{Name: "a.", Rrtype: privType, Class: ClassANY}}}
	updWire, err := upd.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var got Msg
	if err := got.Unpack(updWire); err != nil {
		t.Fatal(err)
	}
	again, err := got.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, updWire) {
		t.Errorf("PrivateRR meta repacked as %d bytes, want %d", len(again), len(updWire))
	}
}
