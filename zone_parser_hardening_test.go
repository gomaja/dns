package dns

import (
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

func TestZoneLineBoundaries(t *testing.T) {
	for _, tc := range []struct {
		data    string
		want    []string
		comment string
	}{
		{"foo\nbar", []string{"foo", "bar"}, ""},
		{"foo\r\nbar", []string{"foo", "bar"}, ""},
		{"foo\n\n \tbar", []string{"foo", "bar"}, ""},
		{"foo; comment\nbar\nbaz", []string{"foo", "bar", "baz"}, "; comment"},
		{"foo ; first\r\nTXT ; second\nbar", []string{"foo", "TXT", "bar"}, "; first ; second"},
		{"\"foo\nbar\"", []string{"foo\nbar"}, ""},
		{"\"foo;\r\nbar\"\nbaz", []string{"foo;\r\nbar", "baz"}, ""},
	} {
		z := NewZoneParser(strings.NewReader("a. 60 TXT ("+tc.data+")\n"), ".", "")
		rr, ok := z.Next()
		if !ok {
			t.Errorf("%q: %v", tc.data, z.Err())
			continue
		}
		if got := rr.(*TXT).Txt; !slices.Equal(got, tc.want) {
			t.Errorf("%q: got %q, want %q", tc.data, got, tc.want)
		}
		if got := z.Comment(); got != tc.comment {
			t.Errorf("%q: comment %q, want %q", tc.data, got, tc.comment)
		}
	}
	// The parser also needs the blank token between positional fields.
	for _, data := range []string{"10\nmail.", "10; priority\nmail.", "10\r\nmail."} {
		rr, err := NewRR("a. MX (" + data + ")")
		if err != nil || rr.(*MX).Preference != 10 || rr.(*MX).Mx != "mail." {
			t.Errorf("MX (%s): got %v, %v", data, rr, err)
		}
	}
}

func TestZoneTTLBounds(t *testing.T) {
	for _, tc := range []struct {
		text  string
		want  uint32
		valid bool
	}{
		{"0", 0, true}, {"1h30m", 5400, true}, {"1W2D3H4M5S", 788645, true},
		{"2147483647", math.MaxInt32, true}, {"596523h847", math.MaxInt32, true},
		{"2147483648", 0, false}, {"4294967295", 0, false}, {"4294967296", 0, false},
		{"596523h848", 0, false}, {"2147483647s1s", 0, false}, {"2147483647w", 0, false},
		{"18446744073709551616", 0, false}, {"18446744073709551617s", 0, false},
		{"99999999999999999999", 0, false}, {"-1", 0, false}, {"", 0, false},
		{"h", 0, false}, {"1hh", 0, false},
	} {
		got, ok := stringToTTL(tc.text)
		if ok != tc.valid || got != tc.want {
			t.Errorf("stringToTTL(%q) = %d, %t, want %d, %t", tc.text, got, ok, tc.want, tc.valid)
		}
	}
	for _, zone := range []string{"a. 2147483648 A 192.0.2.1", "a. IN 2147483648 A 192.0.2.1", "$TTL 2147483648\na. A 192.0.2.1"} {
		if rr, err := NewRR(zone); err == nil || rr != nil {
			t.Errorf("%q: accepted out-of-range TTL: %v", zone, rr)
		}
	}
}

func TestZoneFqdnBytes(t *testing.T) {
	for _, prefix := range []string{"", "a", "\xe9", "é", "界", "𐀀"} {
		for _, tc := range []struct {
			suffix string
			want   bool
		}{{"", false}, {".", true}, {`\.`, false}, {`\\.`, true}, {`\\\.`, false}} {
			s := prefix + tc.suffix
			if got := IsFqdn(s); got != tc.want {
				t.Errorf("IsFqdn(%q) = %t, want %t", s, got, tc.want)
			}
			want := s
			if !tc.want {
				want += "."
			}
			if got := Fqdn(s); got != want {
				t.Errorf("Fqdn(%q) = %q, want %q", s, got, want)
			}
		}
	}
}

func TestZoneGenerateBounds(t *testing.T) {
	for _, zone := range []string{"$GENERATE ", "$GENERATE 0-1 host$ TXT ${bad}\n"} {
		z := NewZoneParser(strings.NewReader(zone), ".", "")
		if rr, ok := z.Next(); ok || z.Err() == nil {
			t.Errorf("%q: want parse error, got %v, %v", zone, rr, z.Err())
		}
	}
	for _, span := range []string{
		"-1-1", "1--1", "2-1", "1-2/0", "1-2/-1", "1-2/", "1-2/2/3",
		"0-65536", "1-1000000000", "2147483648-2147483648", "0-1/2147483648",
		"9223372036854775807-9223372036854775807", "0-1/9223372036854775807",
		"0-18446744073709551616", "0-1/18446744073709551616",
	} {
		z := NewZoneParser(strings.NewReader("$GENERATE "+span+" host$ TXT value\n"), ".", "")
		if rr, ok := z.Next(); ok || z.Err() == nil {
			t.Errorf("range %q: want error before first record, got %v, %v", span, rr, z.Err())
		}
	}
	for _, directive := range []string{
		"0-65535 ; missing template", "0-0 ", "0-1 host${9223372036854775807} TXT value",
		"0-1 host${-9223372036854775808} TXT value", "0-1 host${0,256} TXT value",
		"0-1 host${0,2,d TXT value",
	} {
		z := NewZoneParser(strings.NewReader("$GENERATE "+directive+"\n"), ".", "")
		if rr, ok := z.Next(); ok || z.Err() == nil {
			t.Errorf("%q: want error before first record, got %v, %v", directive, rr, z.Err())
		}
	}

	z := NewZoneParser(strings.NewReader("$GENERATE 0-2147483647/2147483647 host$ TXT value\n"), ".", "")
	for _, name := range []string{"host0.", "host2147483647."} {
		if rr, ok := z.Next(); !ok || rr.Header().Name != name {
			t.Fatalf("want %s, got %v, %v", name, rr, z.Err())
		}
	}
	if rr, ok := z.Next(); ok || z.Err() != nil {
		t.Errorf("want EOF, got %v, %v", rr, z.Err())
	}
}

func TestZoneGenerateReader(t *testing.T) {
	r := &generateReader{s: "a$ TXT $", cur: 1, start: 1, end: 4, step: 2}
	got, err := io.ReadAll(io.LimitReader(r, 64))
	if err != nil || string(got) != "a1 TXT 1\na3 TXT 3\n" {
		t.Errorf("generated text = %q, %v", got, err)
	}
}

func TestZoneGenerateReadError(t *testing.T) {
	input := io.MultiReader(strings.NewReader("$GENERATE 0-1 host$ TXT value "), errReader{})
	z := NewZoneParser(input, ".", "")
	if rr, ok := z.Next(); ok || z.Err() != errTestReadError {
		t.Errorf("generated record from incomplete template: %v, %v", rr, z.Err())
	}
}

func TestZoneGenerateTemplate(t *testing.T) {
	const zone = `$TTL 90
$GENERATE 1-1 a\.$ TXT "\$ $$ \065"
`
	z := NewZoneParser(strings.NewReader(zone), ".", "")
	rr, ok := z.Next()
	if !ok || rr.Header().Name != `a\.1.` || rr.Header().Ttl != 90 || !slices.Equal(rr.(*TXT).Txt, []string{`$ $ \065`}) {
		t.Errorf("generated record = %v, %v", rr, z.Err())
	}
}

func TestZoneGenerateIncludeFS(t *testing.T) {
	z := NewZoneParser(strings.NewReader("$GENERATE 1-1 $$INCLUDE child$\n"), ".", "")
	z.SetIncludeAllowed(true)
	z.SetIncludeFS(fstest.MapFS{"child1": &fstest.MapFile{Data: []byte("a. 1 TXT value\n")}})
	if rr, ok := z.Next(); !ok || rr.Header().Name != "a." {
		t.Fatalf("generated include = %v, %v", rr, z.Err())
	}
	if rr, ok := z.Next(); ok || z.Err() != nil {
		t.Errorf("want EOF, got %v, %v", rr, z.Err())
	}
}

func TestZoneSingleRecordGenerate(t *testing.T) {
	const directive = "$GENERATE 1-2 host$ A 192.0.2.$\n"
	child := filepath.Join(t.TempDir(), "child")
	if err := os.WriteFile(child, []byte(directive), 0600); err != nil {
		t.Fatal(err)
	}
	for _, zone := range []string{directive, "$INCLUDE " + child + "\n"} {
		if rr, err := NewRR(zone); rr != nil || err == nil || !strings.Contains(err.Error(), "$GENERATE") {
			t.Errorf("NewRR(%q) = %v, %v, want $GENERATE error", zone, rr, err)
		}
		if rr, err := ReadRR(strings.NewReader(zone), ""); rr != nil || err == nil || !strings.Contains(err.Error(), "$GENERATE") {
			t.Errorf("ReadRR(%q) = %v, %v, want $GENERATE error", zone, rr, err)
		}
	}
}

func TestZoneIncludeDescriptors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	child := write("child", "first. 60 TXT one\nsecond. 60 TXT two\n")
	parent := write("parent", "$INCLUDE child\n")
	bad := write("bad", "bad. 60 A invalid\n")
	// On macOS /dev/fd reports a different device from the original path.
	// Compare descriptors to descriptors so unrelated open files don't count.
	targets := make(map[string]os.FileInfo)
	for _, path := range []string{child, parent, bad} {
		probe, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat("/dev/fd/" + strconv.Itoa(int(probe.Fd())))
		if closeErr := probe.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil {
			t.Skipf("cannot inspect descriptors: %v", err)
		}
		targets[path] = info
	}

	// Keep finalizers from hiding unclosed files.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))

	zone := "$INCLUDE " + parent + "\n"
	input, err := os.Open(parent)
	if err != nil {
		t.Fatal(err)
	}
	if rr, err := ReadRR(input, parent); err != nil || rr == nil || rr.Header().Name != "first." {
		t.Errorf("ReadRR with caller's file: %v, %v", rr, err)
	}
	if err := input.Close(); err != nil {
		t.Fatalf("caller lost ownership of input: %v", err)
	}
	for range 50 {
		rr, err := NewRR(zone)
		if err != nil || rr == nil || rr.Header().Name != "first." {
			t.Fatalf("NewRR: %v, %v", rr, err)
		}
		rr, err = ReadRR(strings.NewReader(zone), "")
		if err != nil || rr == nil || rr.Header().Name != "first." {
			t.Fatalf("ReadRR: %v, %v", rr, err)
		}
		z := NewZoneParser(strings.NewReader(zone+"$INCLUDE "+bad+"\n"), ".", "")
		z.SetIncludeAllowed(true)
		for _, want := range []string{"first.", "second."} {
			if rr, ok := z.Next(); !ok || rr.Header().Name != want {
				t.Fatalf("want %s, got %v, %v", want, rr, z.Err())
			}
		}
		if rr, ok := z.Next(); ok || z.Err() == nil {
			t.Fatalf("want parse error in bad include, got %v, %v", rr, z.Err())
		}
	}
	fds, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	for path, target := range targets {
		n := 0
		for _, fd := range fds {
			if info, err := os.Stat("/dev/fd/" + fd.Name()); err == nil && os.SameFile(info, target) {
				n++
			}
		}
		if n != 0 {
			t.Errorf("%d descriptors still open for %s", n, path)
		}
	}
}

func TestZoneGenerateAllowed(t *testing.T) {
	const directive = "$GENERATE 1-2 host$ A 192.0.2.$\n"
	for _, zone := range []string{directive, "$INCLUDE child\n"} {
		for _, allow := range []bool{false, true} {
			z := NewZoneParser(strings.NewReader(zone), ".", "")
			z.SetIncludeAllowed(true)
			z.SetIncludeFS(fstest.MapFS{"child": &fstest.MapFile{Data: []byte(directive)}})
			z.SetGenerateAllowed(false)
			if allow {
				z.SetGenerateAllowed(true)
			}
			var names []string
			for rr, ok := z.Next(); ok; rr, ok = z.Next() {
				names = append(names, rr.Header().Name)
			}
			if allow {
				if !slices.Equal(names, []string{"host1.", "host2."}) || z.Err() != nil {
					t.Errorf("enabled: %q, %v", names, z.Err())
				}
			} else if len(names) != 0 || z.Err() == nil || !strings.Contains(z.Err().Error(), "$GENERATE") {
				t.Errorf("disabled: %q, %v", names, z.Err())
			}
		}
	}
}

func TestZoneParserRegressions(t *testing.T) {
	// 1. Unclosed parentheses must fail and must not swallow the next record.
	for _, tc := range []struct {
		name string
		zone string
	}{
		{"nsec_unclosed", "a. 60 NSEC ( b. A\nMX"},
		{"soa_unclosed_comment", "e. 60 SOA ns. mb. ( 1 ; serial\n2 3 4 5"},
		{"hip_unclosed_swallows_next", "a. 60 HIP ( 2 200100107B1A74DF365639CC39F1D578 AwEAAbdx\nrvs1.\nwww. 60 A 192.0.2.9\n"},
		{"apl_unclosed", "a. 60 APL ( 1:10.0.0.0/16\n1:10.1.0.0/16"},
		{"svcb_unclosed", "a. 60 SVCB ( 1 target.\nalpn=h2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rr, err := NewRR(tc.zone); err == nil {
				t.Fatalf("NewRR accepted unclosed parentheses: %v", rr)
			}
			z := NewZoneParser(strings.NewReader(tc.zone), ".", "")
			for _, ok := z.Next(); ok; _, ok = z.Next() {
			}
			if z.Err() == nil {
				t.Fatalf("ZoneParser accepted unclosed parentheses with nil Err()")
			}
		})
	}

	// 2. Valid records with long comments across continued lines must not truncate RDATA.
	t.Run("long_comments_preserve_rdata", func(t *testing.T) {
		in := "a. 60 APL ( 1:10.0.0.0/16 ;" + strings.Repeat("x", 510) +
			"\n1:10.1.0.0/16 1:10.2.0.0/16 ; b\n1:10.3.0.0/16 )"
		rr, err := NewRR(in)
		if err != nil {
			t.Fatalf("NewRR failed on long comment: %v", err)
		}
		apl, ok := rr.(*APL)
		if !ok || len(apl.Prefixes) != 4 {
			t.Fatalf("got %v, want 4 APL prefixes", rr)
		}
	})

	// 3. SOA timers are 32-bit values per RFC 1035 §3.3.13, not RFC 2181 §8 TTLs.
	t.Run("soa_32bit_unit_timers", func(t *testing.T) {
		rr, err := NewRR("e. 60 SOA ns. mb. 1 7200 3600 5000w 3600")
		if err != nil {
			t.Fatalf("NewRR rejected valid 32-bit SOA expire duration: %v", err)
		}
		soa := rr.(*SOA)
		if soa.Expire != 3024000000 {
			t.Fatalf("SOA Expire = %d, want 3024000000", soa.Expire)
		}
		if _, err := NewRR("e. 60 SOA ns. mb. 1 7200 3600 8000w 3600"); err == nil {
			t.Fatal("NewRR accepted > uint32 SOA expire duration")
		}
	})

	// 4. Entry starting with '(' followed by newline is accepted.
	t.Run("leading_open_paren_newline", func(t *testing.T) {
		rr, err := NewRR("(\na. 60 A 192.0.2.1 )")
		if err != nil {
			t.Fatalf("NewRR rejected leading open paren + newline: %v", err)
		}
		a, ok := rr.(*A)
		if !ok || a.Hdr.Name != "a." || a.A.String() != "192.0.2.1" {
			t.Fatalf("unexpected RR: %v", rr)
		}
	})

	// 5. CanonicalName must preserve raw non-UTF-8 octets instead of replacing them with U+FFFD.
	t.Run("canonical_name_raw_octets", func(t *testing.T) {
		c1 := CanonicalName("\xe9.EXAmple.")
		c2 := CanonicalName("\xe8.EXAmple.")
		if c1 == c2 {
			t.Fatalf("CanonicalName collapsed distinct raw octets: %q == %q", c1, c2)
		}
		if c1 != "\xe9.example." || c2 != "\xe8.example." {
			t.Fatalf("got %q and %q, want raw octets preserved", c1, c2)
		}
		if got := CanonicalName("\xe9.example"); got != "\xe9.example." {
			t.Fatalf("CanonicalName(%q) = %q", "\xe9.example", got)
		}
	})

	// 6. $GENERATE syntax errors in stop keep "bad stop" diagnostic.
	t.Run("generate_bad_stop_diagnostic", func(t *testing.T) {
		for _, span := range []string{"1-x", "1-", "1-2-3"} {
			z := NewZoneParser(strings.NewReader("$GENERATE "+span+" host$ TXT value\n"), ".", "")
			if _, ok := z.Next(); ok || z.Err() == nil || !strings.Contains(z.Err().Error(), "bad stop") {
				t.Errorf("span %q: err = %v, want diagnostic containing %q", span, z.Err(), "bad stop")
			}
		}
	})

	// 7. Iterative Next() loop avoids stack overflow on many consecutive empty-output $GENERATE lines.
	t.Run("generate_empty_directives_iterative", func(t *testing.T) {
		const count = 40000
		zone := strings.Repeat("$GENERATE 0-0 $$TTL 1\n", count) + "a. 60 A 192.0.2.1\n"
		z := NewZoneParser(strings.NewReader(zone), ".", "")
		rr, ok := z.Next()
		if !ok || z.Err() != nil || rr.Header().Name != "a." {
			t.Fatalf("got (%v, %t), err=%v; want a.", rr, ok, z.Err())
		}
		if rr, ok := z.Next(); ok || z.Err() != nil {
			t.Fatalf("want EOF, got (%v, %t), err=%v", rr, ok, z.Err())
		}
	})
}

func FuzzZoneParserHardening(f *testing.F) {
	for _, seed := range []string{
		"a. 0 TXT (foo\nbar)", "a. 1 MX (1; comment\r\nmail.)", "a. 1 TXT (\"a\r\nb\")",
		"$TTL 18446744073709551616\na. A 192.0.2.1", "é\\. 1 TXT x", "\xe9. 1 TXT x",
		"$GENERATE 1-1000000000 host$ TXT value", "$INCLUDE child", "${9223372036854775807}", "${-1,3,d}",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 4096 {
			t.Skip()
		}
		// Arbitrary input cannot open files or expand directives.
		z := NewZoneParser(strings.NewReader(data), ".", "")
		z.SetGenerateAllowed(false)
		for n := 0; ; n++ {
			rr, ok := z.Next()
			if !ok {
				break
			}
			if n >= len(data) || rr.Header().Ttl > math.MaxInt32 {
				t.Fatalf("unexpected record %d with TTL %d", n, rr.Header().Ttl)
			}
		}

		// Exercise substitution with a fixed range and a single physical line.
		line, _, _ := strings.Cut(data, "\n")
		z = NewZoneParser(strings.NewReader("$GENERATE 0-3 host$ TXT "+line+"\n"), ".", "")
		for n := 0; ; n++ {
			if _, ok := z.Next(); !ok {
				break
			}
			if n >= 4 {
				t.Fatal("generated more than four records")
			}
		}
	})
}
