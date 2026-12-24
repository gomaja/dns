package dns

import "testing"

func TestServeMuxDSRouting(t *testing.T) {
	const child, parent = "sub.example.org.", "example.org."
	for _, tc := range []struct {
		name  string
		zones []string
		qname string
		qtype uint16
		want  string
	}{
		{"below zone", []string{parent, "."}, child, TypeDS, parent},
		{"at cut", []string{child, parent, "."}, child, TypeDS, parent},
		{"root parent", []string{parent, "."}, parent, TypeDS, "."},
		{"root", []string{"."}, ".", TypeDS, "."},
		{"closest ancestor", []string{parent, "org."}, child, TypeDS, parent},
		{"missing parent", []string{child, "org.", "."}, child, TypeDS, "org."},
		{"child only", []string{child}, child, TypeDS, child},
		{"mixed case", []string{"SUB.example.org.", parent, "."}, "Sub.Example.ORG.", TypeDS, parent},
		{"ordinary exact", []string{child, parent, "."}, child, TypeA, child},
		{"ordinary below", []string{parent, "."}, child, TypeNS, parent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := NewServeMux()
			var got string
			for _, zone := range tc.zones {
				mux.HandleFunc(zone, func(ResponseWriter, *Msg) { got = zone })
			}
			mux.ServeDNS(nil, new(Msg).SetQuestion(tc.qname, tc.qtype))
			if got != tc.want {
				t.Errorf("routed %s %s to %q, want %q", tc.qname, Type(tc.qtype), got, tc.want)
			}
		})
	}
}

func TestDotAsCatchAllWildcard(t *testing.T) {
	mux := NewServeMux()
	mux.Handle(".", HandlerFunc(HelloServer))
	mux.Handle("example.com.", HandlerFunc(AnotherHelloServer))

	handler := mux.match("www.miek.nl.", TypeTXT)
	if handler == nil {
		t.Error("wildcard match failed")
	}

	handler = mux.match("www.example.com.", TypeTXT)
	if handler == nil {
		t.Error("example.com match failed")
	}

	handler = mux.match("a.www.example.com.", TypeTXT)
	if handler == nil {
		t.Error("a.www.example.com match failed")
	}

	handler = mux.match("boe.", TypeTXT)
	if handler == nil {
		t.Error("boe. match failed")
	}
}

func TestCaseFolding(t *testing.T) {
	mux := NewServeMux()
	mux.Handle("_udp.example.com.", HandlerFunc(HelloServer))

	handler := mux.match("_dns._udp.example.com.", TypeSRV)
	if handler == nil {
		t.Error("case sensitive characters folded")
	}

	handler = mux.match("_DNS._UDP.EXAMPLE.COM.", TypeSRV)
	if handler == nil {
		t.Error("case insensitive characters not folded")
	}
}

func TestRootServer(t *testing.T) {
	mux := NewServeMux()
	mux.Handle(".", HandlerFunc(HelloServer))

	handler := mux.match(".", TypeNS)
	if handler == nil {
		t.Error("root match failed")
	}
}

func BenchmarkMuxMatch(b *testing.B) {
	mux := NewServeMux()
	mux.Handle("_udp.example.com.", HandlerFunc(HelloServer))

	bench := func(q string) func(*testing.B) {
		return func(b *testing.B) {
			for n := 0; n < b.N; n++ {
				handler := mux.match(q, TypeSRV)
				if handler == nil {
					b.Fatal("couldn't find match")
				}
			}
		}
	}
	b.Run("lowercase", bench("_dns._udp.example.com."))
	b.Run("uppercase", bench("_DNS._UDP.EXAMPLE.COM."))
}
