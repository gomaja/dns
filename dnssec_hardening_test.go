package dns

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

func hardeningKey() (*DNSKEY, ed25519.PrivateKey) {
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	return &DNSKEY{
		Hdr:   RR_Header{Name: ".", Rrtype: TypeDNSKEY, Class: ClassINET},
		Flags: ZONE, Protocol: 3, Algorithm: ED25519,
		PublicKey: toBase64(priv.Public().(ed25519.PublicKey)),
	}, priv
}

func signedQuery(t testing.TB, additional int, compress bool) (*SIG, *KEY, []byte) {
	t.Helper()
	dnskey, priv := hardeningKey()
	key := &KEY{DNSKEY: *dnskey}
	key.Hdr.Name, key.Hdr.Rrtype = "example.", TypeKEY
	sig := &SIG{RRSIG: RRSIG{
		SignerName: key.Hdr.Name, Algorithm: key.Algorithm, KeyTag: key.KeyTag(),
		Inception: 1, Expiration: 1<<32 - 1,
	}}
	m := &Msg{Question: []Question{{"example.", TypeSOA, ClassINET}}, Compress: compress}
	for i := range additional {
		m.Extra = append(m.Extra, &TXT{
			Hdr: RR_Header{Name: "example.", Rrtype: TypeTXT, Class: ClassINET},
			Txt: []string{fmt.Sprint(i)},
		})
	}
	wire, err := sig.Sign(priv, m)
	if err != nil {
		t.Fatal(err)
	}
	return sig, key, wire
}

func TestSIG0VerifyShortHeader(t *testing.T) {
	sig, key, wire := signedQuery(t, 0, false)
	for n := range headerSize {
		if err := sig.Verify(key, wire[:n:n]); err == nil {
			t.Errorf("accepted %d-byte header", n)
		}
	}

	// Reusing the same SIG struct across Sign calls must clear the previous signature.
	_, priv := hardeningKey()
	m := new(Msg).SetQuestion("example.", TypeA)
	wire2, err := sig.Sign(priv, m)
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(key, wire2); err != nil {
		t.Errorf("reused SIG verify failed: %v", err)
	}
}

func TestSIG0VerifyCounts(t *testing.T) {
	sig, key, wire := signedQuery(t, 0, false)
	binary.BigEndian.PutUint16(wire[10:], 0)
	if err := sig.Verify(key, wire); err != ErrNoSig {
		t.Errorf("ARCOUNT zero: got %v, want ErrNoSig", err)
	}

	// ANCOUNT + NSCOUNT must not wrap back to zero.
	binary.BigEndian.PutUint16(wire[10:], 1)
	binary.BigEndian.PutUint16(wire[6:], 65535)
	binary.BigEndian.PutUint16(wire[8:], 1)
	if err := sig.Verify(key, wire); err == nil || err == ErrSig {
		t.Errorf("impossible section counts reached signature check: %v", err)
	}
}

func TestSIG0VerifyRecordBounds(t *testing.T) {
	sig, key, wire := signedQuery(t, 0, false)
	// The root owner follows the single uncompressed question.
	start := headerSize + len("example.") + 1 + 4
	for _, off := range []int{start + 2, start + 10} { // TYPE, RDLENGTH
		bad := bytes.Clone(wire)
		bad[off]++
		if err := sig.Verify(key, bad); err == nil {
			t.Errorf("accepted changed SIG header byte %d", off)
		}
	}
}

func TestSIG0LargeAdditional(t *testing.T) {
	for _, tc := range []struct {
		n        int
		compress bool
	}{{255, false}, {256, false}, {300, false}, {300, true}} {
		n := tc.n
		_, key, wire := signedQuery(t, n, tc.compress)
		if got := binary.BigEndian.Uint16(wire[10:]); int(got) != n+1 {
			t.Fatalf("ARCOUNT = %d, want %d", got, n+1)
		}
		var m Msg
		if err := m.Unpack(wire); err != nil {
			t.Fatal(err)
		}
		if len(m.Extra) != n+1 {
			t.Fatalf("unpacked %d additional records, want %d", len(m.Extra), n+1)
		}
		sig := m.Extra[n].(*SIG)
		before := bytes.Clone(wire)
		if err := sig.Verify(key, wire); err != nil {
			t.Errorf("Verify with %d additional records: %v", n, err)
		}
		if !bytes.Equal(wire, before) {
			t.Fatal("Verify changed the signed message")
		}
	}
}

func FuzzSIGVerify(f *testing.F) {
	sig, key, wire := signedQuery(f, 1, true)
	for _, n := range []int{0, 5, 11, 12, len(wire) - 1, len(wire)} {
		f.Add(wire[:n])
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		before := bytes.Clone(data)
		err := sig.Verify(key, data)
		if !bytes.Equal(data, before) {
			t.Fatal("Verify changed its input")
		}
		if err == nil && (len(data) < headerSize || binary.BigEndian.Uint16(data[10:]) == 0) {
			t.Fatal("accepted a message without an additional section")
		}
	})
}

func TestIsRRsetCanonicalOwner(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"Example.COM.", "example.com.", true},
		{"Example.COM", "example.com.", true},
		{`A\.B.Example.`, `a\.b.example.`, true},
		{`A\.B.Example.`, `\097\046b.example.`, true},
		{`A\.B.Example.`, "a.b.example.", false},
		{"Ä.example.", "ä.example.", false},
	} {
		set := []RR{
			&TXT{Hdr: RR_Header{Name: tc.a, Rrtype: TypeTXT, Class: ClassINET}, Txt: []string{"one"}},
			&TXT{Hdr: RR_Header{Name: tc.b, Rrtype: TypeTXT, Class: ClassINET}, Txt: []string{"two"}},
		}
		if got := IsRRset(set); got != tc.want {
			t.Errorf("IsRRset(%q, %q) = %t, want %t", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestRRSIGCanonicalOwners(t *testing.T) {
	key, priv := hardeningKey()
	a := &TXT{Hdr: RR_Header{Name: `\065\.b.example.`, Rrtype: TypeTXT, Class: ClassINET}, Txt: []string{"one"}}
	b := &TXT{Hdr: RR_Header{Name: `a\046B.EXAMPLE.`, Rrtype: TypeTXT, Class: ClassINET}, Txt: []string{"two"}}
	set := []RR{a, b}
	sig := &RRSIG{SignerName: key.Hdr.Name, KeyTag: key.KeyTag(), Algorithm: key.Algorithm}
	if err := sig.Sign(priv, set); err != nil {
		t.Fatal(err)
	}
	a.Hdr.Name, b.Hdr.Name = `a\.b.example.`, `A\.B.example.`
	if err := sig.Verify(key, set); err != nil {
		t.Fatal(err)
	}
}

func TestRRSIGWildcardLabels(t *testing.T) {
	key, priv := hardeningKey()
	for _, tc := range []struct {
		owner  string
		labels uint8
	}{
		{"*.example.", 1}, {"*foo.example.", 2}, {`\*foo.example.`, 2},
		{`\*.example.`, 1}, {`\042.example.`, 1}, {`\*.`, 0},
		{"example.", 1}, {".", 0}, {"*.", 0}, {"*", 0}, {"x.*.example.", 3},
	} {
		t.Run(tc.owner, func(t *testing.T) {
			rr := &TXT{Hdr: RR_Header{Name: tc.owner, Rrtype: TypeTXT, Class: ClassINET}, Txt: []string{"text"}}
			set := []RR{rr}
			sig := &RRSIG{SignerName: key.Hdr.Name, KeyTag: key.KeyTag(), Algorithm: key.Algorithm}
			if err := sig.Sign(priv, set); err != nil {
				t.Fatal(err)
			}
			if sig.Labels != tc.labels {
				t.Errorf("Labels = %d, want %d", sig.Labels, tc.labels)
			}
			if err := sig.Verify(key, set); err != nil {
				t.Fatal(err)
			}
			if tc.owner == "*.example." || tc.owner == "*." {
				rr.Hdr.Name = "a.b." + tc.owner[2:]
				sig.Hdr.Name = rr.Hdr.Name
				if err := sig.Verify(key, set); err != nil {
					t.Errorf("expanded wildcard: %v", err)
				}
			}
		})
	}
}

// Hash of dnsex.nl. with zero iterations and salt DEAD (TestPackNsec3).
const dnsexHash = "ROCCJAE8BJJU7HN6T7NG3TNM8ACRS87J"

func TestHashNameLimit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hash        uint8
		iter, limit uint16
		salt, want  string
	}{
		{"dnsex.nl.", SHA1, 0, 0, "DEAD", dnsexHash},
		{`\068nsex.nl.`, SHA1, 0, 0, "dead", dnsexHash},
		{"a.b.c.example.org.", SHA1, 2, 2, "DEAD", "6LQ07OAHBTOOEU2R9ANI2AT70K5O0RCG"},
		{"dnsex.nl.", SHA1, 1, 0, "DEAD", ""},
		{"dnsex.nl.", SHA1, 65535, 100, "DEAD", ""},
		{"dnsex.nl.", 0, 0, 0, "", ""},
		{"dnsex.nl.", SHA1, 0, 0, "abz0", ""},
		{"dnsex.nl.", SHA1, 0, 0, "abc", ""},
		{"dnsex.nl.", SHA1, 0, 0, strings.Repeat("ee", 256), ""},
		{"relative", SHA1, 0, 0, "", ""},
		{"", SHA1, 0, 0, "", ""},
	} {
		got, err := HashNameLimit(tc.name, tc.hash, tc.iter, tc.salt, tc.limit)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%q algorithm %d, iterations %d, limit %d: got %q, %v, want %q", tc.name, tc.hash, tc.iter, tc.limit, got, err, tc.want)
		}
	}
	if HashName("dnsex.nl.", SHA1, 65535, "") == "" {
		t.Error("HashName no longer supports the full iteration range")
	}
}

func TestNSEC3HashIntervals(t *testing.T) {
	lo, hi := "P"+dnsexHash[1:], "T"+dnsexHash[1:]
	for _, tc := range []struct {
		owner, next  string
		match, cover bool
	}{
		{lo, hi, false, true},
		{lo, "Q" + lo[1:], false, false},
		{dnsexHash, hi, true, false},
		{lo, dnsexHash, false, false},
		{hi, lo, false, false},
		{hi, "U" + hi[1:], false, false},
		{hi, dnsexHash, false, false},
		{hi, "S" + hi[1:], false, true},
		{lo, "A" + lo[1:], false, true},
		{hi, hi, false, true},
		{dnsexHash, dnsexHash, true, false},
	} {
		for _, fold := range []func(string) string{
			strings.ToUpper, strings.ToLower,
			func(s string) string { return strings.ToLower(s[:3]) + s[3:] },
		} {
			rr := &NSEC3{
				Hdr:  RR_Header{Name: fold(tc.owner) + ".NL."},
				Hash: SHA1, Salt: "DEAD", NextDomain: fold(tc.next),
			}
			match, cover := rr.Match("Dnsex.nl."), rr.Cover("Dnsex.nl.")
			if match != tc.match || cover != tc.cover {
				t.Errorf("%s to %s: Match, Cover = %t, %t, want %t, %t", rr.Hdr.Name, rr.NextDomain, match, cover, tc.match, tc.cover)
			}
		}
	}
}

func TestNSEC3InvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name, salt string
		hash       uint8
	}{
		{"dnsex.nl.", "DEAD", 0},
		{"dnsex.nl.", "BAD", SHA1},
		{"dnsex.nl.", "GG", SHA1},
		{"dnsex.nl.", strings.Repeat("ee", 256), SHA1},
		{"bad..nl.", "DEAD", SHA1},
		{"outside.example.", "DEAD", SHA1},
	} {
		rr := &NSEC3{Hdr: RR_Header{Name: dnsexHash + ".nl."}, Hash: tc.hash, Salt: tc.salt, NextDomain: dnsexHash}
		if rr.Match(tc.name) || rr.Cover(tc.name) {
			t.Errorf("accepted %q with hash %d and %d salt characters", tc.name, tc.hash, len(tc.salt))
		}
	}
}

func TestNSEC3HashBounds(t *testing.T) {
	rr := &NSEC3{Hdr: RR_Header{Name: dnsexHash + ".nl."}, Hash: SHA1, Salt: "DEAD"}
	for _, bad := range []string{"", "Z" + dnsexHash[1:], dnsexHash[:31]} {
		rr.NextDomain = bad
		if rr.Cover("other.nl.") {
			t.Errorf("covered with malformed next hash %q", bad)
		}
		rr.Hdr.Name = bad + ".nl."
		rr.NextDomain = dnsexHash
		if rr.Cover("other.nl.") || rr.Match("other.nl.") {
			t.Errorf("accepted malformed owner hash %q", bad)
		}
		rr.Hdr.Name = dnsexHash + ".nl."
	}
}

func TestNSEC3OwnerZone(t *testing.T) {
	rr := &NSEC3{Hash: SHA1, Salt: "DEAD", NextDomain: dnsexHash}
	rr.Hdr.Name = dnsexHash + "."
	if !rr.Match("dnsex.nl.") || !rr.Cover("other.nl.") {
		t.Error("valid root-zone owner rejected")
	}
	rr.Hdr.Name += "."
	if rr.Match("dnsex.nl.") || rr.Cover("other.nl.") {
		t.Error("treated an empty interior label as the root zone")
	}
}

func FuzzNSEC3CoverMatch(f *testing.F) {
	f.Add(dnsexHash+".nl.", strings.ToLower(dnsexHash), "dnsex.nl.", "DEAD", uint8(SHA1))
	f.Add("T"+dnsexHash[1:]+".nl.", "p"+dnsexHash[1:], "dnsex.nl.", "DEAD", uint8(SHA1))
	f.Add("invalid", "", ".", "", uint8(0))
	f.Fuzz(func(t *testing.T, owner, next, name, salt string, hash uint8) {
		rr := &NSEC3{Hdr: RR_Header{Name: owner}, Hash: hash, Salt: salt, NextDomain: next}
		match, cover := rr.Match(name), rr.Cover(name)
		if match && cover {
			t.Fatal("covered a matching name")
		}
		if (match || cover) && HashName(name, hash, 0, salt) == "" {
			t.Fatal("accepted a failed hash")
		}
	})
}

func TestHexFieldLength(t *testing.T) {
	for _, tc := range []struct {
		kind, format string
	}{
		{"NSEC3", dnsexHash + ".nl. IN NSEC3 1 0 0 %s " + dnsexHash + " NS"},
		{"NSEC3PARAM", "nl. IN NSEC3PARAM 1 0 0 %s"},
		{"HIP", "host.nl. IN HIP 2 %s AQID rv.nl."},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			for _, size := range []int{127, 128, 255} {
				field := strings.Repeat("ab", size)
				rr, err := NewRR(fmt.Sprintf(tc.format, field))
				if err != nil {
					t.Fatal(err)
				}
				check := func(r RR) {
					t.Helper()
					var length uint8
					var value string
					switch v := r.(type) {
					case *NSEC3:
						length, value = v.SaltLength, v.Salt
					case *NSEC3PARAM:
						length, value = v.SaltLength, v.Salt
					case *HIP:
						length, value = v.HitLength, v.Hit
					}
					if int(length) != size || !strings.EqualFold(value, field) {
						t.Errorf("%d octets: length = %d, got %d hex characters", size, length, len(value))
					}
				}
				check(rr)
				buf := make([]byte, Len(rr))
				n, err := PackRR(rr, buf, 0, nil, false)
				if err != nil {
					t.Fatal(err)
				}
				got, off, err := UnpackRR(buf[:n], 0)
				if err != nil || off != n {
					t.Errorf("%d octets: unpacked %d of %d bytes: %v", size, off, n, err)
					continue
				}
				check(got)
				if got.String() != rr.String() {
					t.Errorf("%d octets: record changed on round trip", size)
				}
			}
			for _, field := range []string{"abc", "abxz", strings.Repeat("ff", 256)} {
				if _, err := NewRR(fmt.Sprintf(tc.format, field)); err == nil {
					t.Errorf("accepted invalid field of %d characters", len(field))
				} else if _, ok := err.(*ParseError); !ok {
					t.Errorf("expected *ParseError, got %T", err)
				}
			}
		})
	}
}
