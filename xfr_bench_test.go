package dns

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

type frameReader struct {
	net.Conn
	r bytes.Reader
}

func (c *frameReader) Read(b []byte) (int, error)    { return c.r.Read(b) }
func (*frameReader) SetReadDeadline(time.Time) error { return nil }

func framedMessage(p []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...)
}

func BenchmarkReadTCP(b *testing.B) {
	for _, size := range []int{64, 16 << 10} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			frame := framedMessage(make([]byte, size))
			s := &Server{started: true}
			c := new(frameReader)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				c.r.Reset(frame)
				if p, err := s.readTCP(c, time.Second); err != nil || len(p) != size {
					b.Fatalf("read %d bytes: %v", len(p), err)
				}
			}
		})
	}
}

func transferFrame(t testing.TB) []byte {
	q := new(Msg).SetAxfr("example.")
	m := new(Msg).SetReply(q)
	m.Answer = []RR{&A{Hdr: RR_Header{Name: "example.", Rrtype: TypeA, Class: ClassINET}, A: net.IPv4(192, 0, 2, 1)}}
	return framedMessage(packRequest(t, m))
}

func BenchmarkTransferReadMsg(b *testing.B) {
	frame := transferFrame(b)
	c := new(frameReader)
	tr := &Transfer{Conn: &Conn{Conn: c}}
	b.ReportAllocs()
	for b.Loop() {
		c.r.Reset(frame)
		if _, err := tr.ReadMsg(); err != nil {
			b.Fatal(err)
		}
	}
}

// Use a fixed wire query and a persistent client to isolate server costs.
func BenchmarkServeWire(b *testing.B) {
	for _, network := range []string{"udp", "tcp"} {
		b.Run(network, func(b *testing.B) {
			start := RunLocalUDPServer
			q := new(Msg).SetQuestion("example.", TypeA)
			wire := packRequest(b, q)
			if network == "tcp" {
				start = RunLocalTCPServer
				wire = framedMessage(wire)
			}
			s, addr, _, err := start("127.0.0.1:0", func(s *Server) {
				s.MaxTCPQueries = -1
				s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) {
					if err := w.WriteMsg(new(Msg).SetReply(q)); err != nil {
						b.Error(err)
					}
				})
			})
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = s.Shutdown() }()
			c, err := net.Dial(network, addr)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			reply := make([]byte, len(wire))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.Write(wire); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(c, reply); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestTransferReadMsgAllocations(t *testing.T) {
	frame := transferFrame(t)
	for _, reuse := range []bool{false, true} {
		c := new(frameReader)
		tr := &Transfer{Conn: &Conn{Conn: c}}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range 100 {
			if !reuse {
				tr = &Transfer{Conn: &Conn{Conn: c}}
			}
			c.r.Reset(frame)
			if _, err := tr.ReadMsg(); err != nil {
				t.Fatal(err)
			}
		}
		runtime.ReadMemStats(&after)
		if got := (after.TotalAlloc - before.TotalAlloc) / 100; got > 4096 {
			t.Fatalf("reuse=%t: allocated %d bytes per %d-byte frame", reuse, got, len(frame))
		}
	}
}

// A third-party decoder can keep the slice passed to Unpack.
type borrowedRdata struct {
	PrivateRdata
	data []byte
}

func (r *borrowedRdata) Unpack(p []byte) (int, error) {
	r.data = p
	return len(p), nil
}

func TestTransferReadMsgOwnsRdata(t *testing.T) {
	const code = 65432
	PrivateHandle("BORROWED", code, func() PrivateRdata { return new(borrowedRdata) })
	defer PrivateHandleRemove(code)
	frame := transferFrame(t)
	// Replace the A record type, keeping the four payload bytes.
	binary.BigEndian.PutUint16(frame[len(frame)-14:], code)
	c := new(frameReader)
	tr := &Transfer{Conn: &Conn{Conn: c}}
	c.r.Reset(frame)
	m, err := tr.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	frame[len(frame)-1] = 2
	c.r.Reset(frame)
	if _, err := tr.ReadMsg(); err != nil {
		t.Fatal(err)
	}
	if got := m.Answer[0].(*PrivateRR).Data.(*borrowedRdata).data; !bytes.Equal(got, []byte{192, 0, 2, 1}) {
		t.Fatalf("second frame changed private RDATA to %v", got)
	}
}
