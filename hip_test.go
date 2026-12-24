package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// A 16-byte HIT and a three-byte public key precede the rendezvous servers.
const hipTestPrefix = "\x10\x02\x00\x03" + "0123456789abcdef" + "\x01\x02\x03"

// hipQuery puts raw HIP RDATA in a single answer. The 255-octet question
// name at offset 12 expands to four presentation bytes per label octet.
func hipQuery(rdata []byte) []byte {
	wire := []byte{0x12, 0x34, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0}
	for _, n := range []int{63, 63, 63, 61} {
		wire = append(wire, byte(n))
		wire = append(wire, bytes.Repeat([]byte{0xff}, n)...)
	}
	wire = append(wire, 0, 0, byte(TypeHIP), 0, ClassINET)
	// The RR owner may be compressed even though the RDATA may not.
	wire = append(wire, 0xc0, 12, 0, byte(TypeHIP), 0, ClassINET, 0, 0, 0, 0)
	wire = binary.BigEndian.AppendUint16(wire, uint16(len(rdata)))
	return append(wire, rdata...)
}

func hipAllocatedBytes(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestHIPCompressedRendezvousServers(t *testing.T) {
	const size = 60 << 10
	count := (size - len(hipQuery([]byte(hipTestPrefix)))) / 2
	rdata := []byte(hipTestPrefix + strings.Repeat("\xc0\x0c", count))
	for i, section := range []string{"Answer", "Authority", "Additional"} {
		t.Run(section, func(t *testing.T) {
			wire := hipQuery(rdata)
			wire[7] = 0
			wire[7+2*i] = 1 // ANCOUNT, NSCOUNT or ARCOUNT
			if len(wire) != size {
				t.Fatalf("query length = %d, want %d", len(wire), size)
			}

			var msg Msg
			var err error
			unpack := hipAllocatedBytes(func() { err = msg.Unpack(wire) })
			if !errors.Is(err, ErrRdata) {
				t.Errorf("Unpack error = %v, want ErrRdata", err)
			}

			var reply bytes.Buffer
			var invalid error
			srv := Server{
				MsgAcceptFunc:  DefaultMsgAcceptFunc,
				MsgInvalidFunc: func(_ []byte, err error) { invalid = err },
				Handler: HandlerFunc(func(ResponseWriter, *Msg) {
					t.Error("handler received compressed HIP RDATA")
				}),
			}
			serve := hipAllocatedBytes(func() { srv.serveDNS(wire, &response{writer: &reply}) })
			t.Logf("%d bytes, %d pointers: Unpack allocated %d bytes, serveDNS allocated %d bytes", len(wire), count, unpack, serve)
			if unpack >= 1<<20 || serve >= 1<<20 {
				t.Errorf("expected allocations below 1 MiB, got Unpack %d, serveDNS %d", unpack, serve)
			}
			if !errors.Is(invalid, ErrRdata) {
				t.Errorf("MsgInvalidFunc error = %v, want ErrRdata", invalid)
			}
			var resp Msg
			if err := resp.Unpack(reply.Bytes()); err != nil {
				t.Fatalf("unpack response: %v", err)
			}
			if !resp.Response || resp.Id != 0x1234 || resp.Rcode != RcodeFormatError {
				t.Errorf("want FORMERR for query 0x1234, got %v", &resp)
			}
		})
	}
}

func TestHIPRendezvousServersRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name    string
		servers []string
		wire    string
	}{
		{"none", nil, ""},
		{"one", []string{"rvs.example."}, "\x03rvs\x07example\x00"},
		{"multiple", []string{"rvs.example.", "other.example."}, "\x03rvs\x07example\x00\x05other\x07example\x00"},
		{"pointer bytes in label", []string{"\\192\\012.example."}, "\x02\xc0\x0c\x07example\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := &HIP{
				Hdr: RR_Header{
					Name: "example.", Rrtype: TypeHIP, Class: ClassINET,
					Rdlength: uint16(len(hipTestPrefix) + len(tc.wire)),
				},
				HitLength:          16,
				PublicKeyAlgorithm: 2,
				PublicKeyLength:    3,
				Hit:                "30313233343536373839616263646566",
				PublicKey:          "AQID",
				RendezvousServers:  tc.servers,
			}
			m := Msg{Compress: true, Question: []Question{{"example.", TypeHIP, ClassINET}}, Answer: []RR{want}}
			wire, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasSuffix(wire, []byte(hipTestPrefix+tc.wire)) {
				t.Fatalf("expected uncompressed HIP RDATA, got %x", wire)
			}
			var got Msg
			if err := got.Unpack(wire); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Answer, m.Answer) {
				t.Fatalf("got %v, want %v", got.Answer, m.Answer)
			}
			got.Compress = true
			repacked, err := got.Pack()
			if err != nil || !bytes.Equal(repacked, wire) {
				t.Fatalf("repacked %x, want %x, error %v", repacked, wire, err)
			}
		})
	}
}

func TestHIPInvalidRendezvousServers(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire string
	}{
		{"pointer", "\xc0\x0c"},
		{"pointer after label", "\x03foo\xc0\x0c"},
		// Target the second label so the expanded name would fit in 255 octets.
		{"compressed suffix", "\x03foo\xc0\x4c"},
		{"pointer in second name", "\x03foo\x00\xc0\x0c"},
		{"truncated pointer", "\xc0"},
		{"truncated label", "\x03fo"},
		{"missing root", "\x03foo"},
		{"invalid label 01", "\x40"},
		{"invalid label 10", "\x80"},
		{"overlong name", strings.Repeat("\x3f"+strings.Repeat("x", 63), 4) + "\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m Msg
			if err := m.Unpack(hipQuery([]byte(hipTestPrefix + tc.wire))); err == nil {
				t.Error("accepted invalid HIP rendezvous server name")
			}
		})
	}
}

func FuzzUnpackHIPAllocationBound(f *testing.F) {
	f.Add([]byte(hipTestPrefix))
	f.Add([]byte(hipTestPrefix + "\x03foo\x00\x03bar\x00"))
	f.Add([]byte(hipTestPrefix + "\x03foo\xc0\x0c"))
	f.Add([]byte(hipTestPrefix + strings.Repeat("\xc0\x0c", 1024)))
	f.Add(hipQuery([]byte(hipTestPrefix + "\x03foo\x00")))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxMsgSize {
			return
		}
		check := func(wire []byte) {
			var m Msg
			n := hipAllocatedBytes(func() { _ = m.Unpack(wire) })
			// Allow fixed runtime overhead and linear growth for escaped
			// labels, slice resizing and legal compression outside HIP.
			if limit := uint64(64<<10 + 256*len(wire)); n > limit {
				t.Fatalf("Unpack allocated %d bytes for %d octets, limit %d", n, len(wire), limit)
			}
		}
		check(data)
		if wire := hipQuery(data); len(wire) <= MaxMsgSize {
			check(wire)
		}
	})
}
