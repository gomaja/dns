package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type customUDPReader struct {
	Reader
	size int
}

func (r customUDPReader) ReadUDP(c *net.UDPConn, _ time.Duration) ([]byte, *SessionUDP, error) {
	b := make([]byte, r.size)
	n, s, err := ReadFromSessionUDP(c, b)
	if err != nil {
		return nil, nil, err
	}
	return b[:n], s, nil
}

func TestCustomUDPReader(t *testing.T) {
	for _, size := range []int{512, 4096} {
		s, addr, _, err := RunLocalUDPServer("127.0.0.1:0", func(s *Server) {
			s.Handler = HandlerFunc(func(w ResponseWriter, q *Msg) { _ = w.WriteMsg(new(Msg).SetReply(q)) })
			s.DecorateReader = func(r Reader) Reader { return customUDPReader{r, size} }
		})
		if err != nil {
			t.Fatal(err)
		}
		c := &Client{Timeout: 500 * time.Millisecond}
		big := new(Msg).SetQuestion("example.", TypeA).SetEdns0(1232, false)
		big.IsEdns0().Option = []EDNS0{&EDNS0_PADDING{Padding: make([]byte, 700)}}
		if r, _, err := c.Exchange(big, addr); size == 4096 && (err != nil || r.Rcode != RcodeSuccess) {
			t.Errorf("complete 740-octet query refused: %v %v", r, err)
		}
		if _, _, err := c.Exchange(new(Msg).SetQuestion("example.", TypeA), addr); err != nil {
			t.Errorf("listener dead after one oversized datagram: %v", err)
		}
		_ = s.Shutdown()
	}
}

func TestRejectCost(t *testing.T) {
	m := append(make([]byte, headerSize), bytes.Repeat([]byte{1, 'a'}, 127)...)
	m = append(m, 0, 0, 1, 0, 1)
	for len(m)+6 <= MaxMsgSize {
		m = append(m, 0xC0, headerSize, 0, 1, 0, 1)
	}
	binary.BigEndian.PutUint16(m[4:], uint16((len(m)-headerSize-259)/6+1))
	m[11] = 1
	s := &Server{MsgAcceptFunc: DefaultMsgAcceptFunc}
	if n := testing.AllocsPerRun(5, func() { s.serveDNS(m, &response{writer: io.Discard}) }); n > 10 {
		t.Errorf("%.0f allocations to refuse one message", n)
	}
}

func TestBadTSIGAndBadVersion(t *testing.T) {
	q := new(Msg).SetQuestion("example.", TypeA).SetEdns0(1232, false)
	q.IsEdns0().SetVersion(1)
	q.SetTsig("unknown.", HmacSHA256, 300, time.Now().Unix())
	m, _, err := TsigGenerate(q, "YWJjZA==", "", false)
	if err != nil {
		t.Fatal(err)
	}
	var status error
	s := &Server{
		MsgAcceptFunc:  DefaultMsgAcceptFunc,
		MsgInvalidFunc: func(_ []byte, err error) { t.Errorf("handler bypassed: %v", err) },
		Handler:        HandlerFunc(func(w ResponseWriter, _ *Msg) { status = w.TsigStatus() }),
	}
	s.serveDNS(m, &response{writer: io.Discard, tsigProvider: tsigSecretProvider{"low.": "YWJjZA=="}})
	if !errors.Is(status, ErrSecret) {
		t.Errorf("TsigStatus = %v, want %v", status, ErrSecret)
	}
}
