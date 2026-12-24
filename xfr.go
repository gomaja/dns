package dns

import (
	"crypto"
	"crypto/tls"
	"fmt"
	"time"
)

// Envelope is used when doing a zone transfer with a remote server.
type Envelope struct {
	RR    []RR  // The set of RRs in the answer section of the xfr reply message.
	Error error // If something went wrong, this contains the error.
}

const maxTsigUnsignedMessages = 99 // RFC 8945 §5.3.1

// A Transfer defines parameters that are used during a zone transfer.
type Transfer struct {
	*Conn
	DialTimeout       time.Duration     // net.DialTimeout, defaults to 2 seconds
	ReadTimeout       time.Duration     // net.Conn.SetReadTimeout value for connections, defaults to 2 seconds
	WriteTimeout      time.Duration     // net.Conn.SetWriteTimeout value for connections, defaults to 2 seconds
	TsigProvider      TsigProvider      // An implementation of the TsigProvider interface. If defined it replaces TsigSecret and is used for all TSIG operations.
	TsigSecret        map[string]string // Secret(s) for Tsig map[<zonename>]<base64 secret>, zonename must be in canonical form (lowercase, fqdn, see RFC 4034 Section 6.2)
	tsigTimersOnly    bool
	tsigSignedFirst   bool
	tsigLastMsgSigned bool
	tsigUnsignedCount int
	tsigUnsignedBuf   []byte
	TLS               *tls.Config // TLS config. If Xfr over TLS will be attempted
}

func (t *Transfer) tsigProvider() TsigProvider {
	if t.TsigProvider != nil {
		return t.TsigProvider
	}
	if t.TsigSecret != nil {
		return tsigSecretProvider(t.TsigSecret)
	}
	return nil
}

// TODO: Think we need to away to stop the transfer

// In performs an incoming transfer with the server in a.
// If you would like to set the source IP, or some other attribute
// of a Dialer for a Transfer, you can do so by specifying the attributes
// in the Transfer.Conn:
//
//	d := net.Dialer{LocalAddr: transfer_source}
//	con, err := d.Dial("tcp", master)
//	dnscon := &dns.Conn{Conn:con}
//	transfer = &dns.Transfer{Conn: dnscon}
//	channel, err := transfer.In(message, master)
func (t *Transfer) In(q *Msg, a string) (env chan *Envelope, err error) {
	switch q.Question[0].Qtype {
	case TypeAXFR, TypeIXFR:
	default:
		return nil, &Error{"unsupported question type"}
	}

	timeout := dnsTimeout
	if t.DialTimeout != 0 {
		timeout = t.DialTimeout
	}

	if t.Conn == nil {
		if t.TLS != nil {
			t.Conn, err = DialTimeoutWithTLS("tcp-tls", a, t.TLS, timeout)
		} else {
			t.Conn, err = DialTimeout("tcp", a, timeout)
		}
		if err != nil {
			return nil, err
		}
	}

	t.tsigTimersOnly = false
	t.tsigSignedFirst = false
	t.tsigLastMsgSigned = false
	t.tsigUnsignedCount = 0
	t.tsigUnsignedBuf = nil

	if err := t.WriteMsg(q); err != nil {
		return nil, err
	}

	env = make(chan *Envelope)
	switch q.Question[0].Qtype {
	case TypeAXFR:
		go t.inAxfr(q, env)
	case TypeIXFR:
		go t.inIxfr(q, env)
	}

	return env, nil
}

func (t *Transfer) inAxfr(q *Msg, c chan *Envelope) {
	first := true
	defer func() {
		// First close the connection, then the channel. This allows functions blocked on
		// the channel to assume that the connection is closed and no further operations are
		// pending when they resume.
		t.Close()
		close(c)
	}()
	timeout := dnsTimeout
	if t.ReadTimeout != 0 {
		timeout = t.ReadTimeout
	}
	for {
		t.Conn.SetReadDeadline(time.Now().Add(timeout))
		in, err := t.ReadMsg()
		if err != nil {
			c <- &Envelope{nil, err}
			return
		}
		if q.Id != in.Id {
			c <- &Envelope{in.Answer, ErrId}
			return
		}
		// RFC 5936 §2.2 Note e: every AXFR response message must carry NOERROR;
		// any non-zero RCODE aborts the transfer.
		if in.Rcode != RcodeSuccess {
			c <- &Envelope{in.Answer, &Error{err: fmt.Sprintf(errXFR, in.Rcode)}}
			return
		}
		if first {
			if !isSOAFirst(in) {
				c <- &Envelope{in.Answer, ErrSoa}
				return
			}
			first = !first
			// only one answer that is SOA, receive more
			if len(in.Answer) == 1 {
				t.tsigTimersOnly = true
				c <- &Envelope{in.Answer, nil}
				continue
			}
		}

		if !first {
			t.tsigTimersOnly = true // Subsequent envelopes use this.
			if isSOALast(in) {
				if t.tsigProvider() != nil && !t.tsigLastMsgSigned {
					c <- &Envelope{nil, ErrNoSig}
					return
				}
				c <- &Envelope{in.Answer, nil}
				return
			}
			c <- &Envelope{in.Answer, nil}
		}
	}
}

func (t *Transfer) inIxfr(q *Msg, c chan *Envelope) {
	var serial uint32 // The first serial seen is the current server serial
	axfr := true
	n := 0
	qser := q.Ns[0].(*SOA).Serial
	defer func() {
		// First close the connection, then the channel. This allows functions blocked on
		// the channel to assume that the connection is closed and no further operations are
		// pending when they resume.
		t.Close()
		close(c)
	}()
	timeout := dnsTimeout
	if t.ReadTimeout != 0 {
		timeout = t.ReadTimeout
	}
	for {
		t.SetReadDeadline(time.Now().Add(timeout))
		in, err := t.ReadMsg()
		if err != nil {
			c <- &Envelope{nil, err}
			return
		}
		if q.Id != in.Id {
			c <- &Envelope{in.Answer, ErrId}
			return
		}
		if in.Rcode != RcodeSuccess {
			c <- &Envelope{in.Answer, &Error{err: fmt.Sprintf(errXFR, in.Rcode)}}
			return
		}
		if n == 0 {
			// Check if the returned answer is ok
			if !isSOAFirst(in) {
				c <- &Envelope{in.Answer, ErrSoa}
				return
			}
			// This serial is important
			serial = in.Answer[0].(*SOA).Serial
			// Check if there are no changes in zone
			if qser >= serial {
				c <- &Envelope{in.Answer, nil}
				return
			}
		}
		// Now we need to check each message for SOA records, to see what we need to do
		t.tsigTimersOnly = true
		for _, rr := range in.Answer {
			if v, ok := rr.(*SOA); ok {
				if v.Serial == serial {
					n++
					// quit if it's a full axfr or the servers' SOA is repeated the third time
					if axfr && n == 2 || n == 3 {
						if t.tsigProvider() != nil && !t.tsigLastMsgSigned {
							c <- &Envelope{nil, ErrNoSig}
							return
						}
						c <- &Envelope{in.Answer, nil}
						return
					}
				} else if axfr {
					// it's an ixfr
					axfr = false
				}
			}
		}
		c <- &Envelope{in.Answer, nil}
	}
}

// Out performs an outgoing transfer with the client connecting in w.
// Basic use pattern:
//
//	ch := make(chan *dns.Envelope)
//	tr := new(dns.Transfer)
//	var wg sync.WaitGroup
//	wg.Add(1)
//	go func() {
//		tr.Out(w, r, ch)
//		wg.Done()
//	}()
//	ch <- &dns.Envelope{RR: []dns.RR{soa, rr1, rr2, rr3, soa}}
//	close(ch)
//	wg.Wait() // wait until everything is written out
//	w.Close() // close connection
//
// The server is responsible for sending the correct sequence of RRs through the channel ch.
// Out splits large envelopes at record boundaries to fit the TCP message limit.
// On an envelope or write error, Out discards the remaining envelopes until ch
// is closed, then returns the error. The producer must always close ch.
func (t *Transfer) Out(w ResponseWriter, q *Msg, ch chan *Envelope) error {
	for x := range ch {
		err := x.Error
		if err == nil {
			err = writeXfrEnvelope(w, q, x.RR)
		}
		if err != nil {
			for range ch {
			}
			return err
		}
	}
	return nil
}

func writeXfrEnvelope(w ResponseWriter, q *Msg, records []RR) error {
	for {
		// Keep the question on every message (RFC 5936 §2.2.2).
		r := new(Msg).SetReply(q)
		r.Authoritative = true
		if opt := q.IsEdns0(); opt != nil {
			// Include a fresh OPT on every response (RFC 6891 §§6.1.1,
			// 6.2.3 and RFC 9103 §6.3.4). Copy the DO bit (RFC 6840 §5.6).
			r.SetEdns0(max(opt.UDPSize(), MinMsgSize), opt.Do())
		}
		var macSize int
		if tsig := q.IsTsig(); tsig != nil && w.TsigStatus() == nil {
			r.SetTsig(tsig.Hdr.Name, tsig.Algorithm, tsig.Fudge, time.Now().Unix())
			macSize = xfrMACSize(tsig)
		}

		// With compression off, RR lengths are additive. WriteMsg fills
		// in the MAC after sizing. Split only between whole records
		// (RFC 5936 §§2, 2.2 and RFC 1995 §4, Errata 3197).
		n, err := xfrRecordCount(records, MaxMsgSize-r.Len()-macSize)
		if err != nil {
			return err
		}
		r.Answer = append(r.Answer, records[:n]...)
		if err := w.WriteMsg(r); err != nil {
			return err
		}
		// WriteMsg retains the prior MAC. Only the timers are included
		// in subsequent signatures (RFC 8945 §5.3.1).
		w.TsigTimersOnly(true)
		records = records[n:]
		if len(records) == 0 {
			return nil
		}
	}
}

func xfrRecordCount(records []RR, limit int) (int, error) {
	used := 0
	for i, rr := range records {
		if rr == nil {
			return 0, &Error{err: "nil rr"}
		}
		size := Len(rr)
		if size > limit {
			// Len can overestimate escaped text. Check the actual wire
			// length before rejecting a record that cannot fit on its own.
			var err error
			_, size, err = packRR(rr, make([]byte, MaxMsgSize), 0, compressionMap{}, false)
			if err != nil {
				return 0, err
			}
			if size > limit {
				return 0, &Error{err: "transfer record too large"}
			}
		}
		if used+size > limit {
			return i, nil
		}
		used += size
	}
	return len(records), nil
}

// Reserve the full response digest even for a truncated request MAC
// (RFC 8945 §5.2.2.1). For custom algorithms use the request's MAC size.
func xfrMACSize(tsig *TSIG) int {
	switch CanonicalName(tsig.Algorithm) {
	case HmacSHA1:
		return crypto.SHA1.Size()
	case HmacSHA224:
		return crypto.SHA224.Size()
	case HmacSHA256:
		return crypto.SHA256.Size()
	case HmacSHA384:
		return crypto.SHA384.Size()
	case HmacSHA512:
		return crypto.SHA512.Size()
	default:
		return int(tsig.MACSize)
	}
}

// ReadMsg reads a message from the transfer connection t.
func (t *Transfer) ReadMsg() (*Msg, error) {
	m := new(Msg)
	p := make([]byte, MaxMsgSize)
	n, err := t.Read(p)
	if err != nil && n == 0 {
		return nil, err
	}
	p = p[:n]
	if err := m.Unpack(p); err != nil {
		return nil, err
	}

	if tp := t.tsigProvider(); tp != nil {
		ts := m.IsTsig()
		if ts == nil {
			// RFC 8945 §5.3.1: first message MUST contain TSIG; up to 99
			// intermediary messages may omit TSIG and are digested verbatim
			// ahead of the next signed message.
			if !t.tsigSignedFirst || t.tsigUnsignedCount >= maxTsigUnsignedMessages {
				return m, ErrNoSig
			}
			t.tsigUnsignedCount++
			t.tsigUnsignedBuf = append(t.tsigUnsignedBuf, p...)
			t.tsigLastMsgSigned = false
			return m, nil
		}
		// Need to work on the original message p, as that was used to calculate the tsig.
		err = tsigVerifyWithPrefix(t.tsigUnsignedBuf, p, tp, t.tsigRequestMAC, t.tsigTimersOnly, uint64(time.Now().Unix()))
		if err == nil {
			t.tsigSignedFirst = true
			t.tsigLastMsgSigned = true
			t.tsigUnsignedCount = 0
			t.tsigUnsignedBuf = nil
			t.tsigRequestMAC = ts.MAC
		}
	}
	return m, err
}

// WriteMsg writes a message through the transfer connection t.
func (t *Transfer) WriteMsg(m *Msg) (err error) {
	var out []byte
	if ts, tp := m.IsTsig(), t.tsigProvider(); ts != nil && tp != nil {
		out, t.tsigRequestMAC, err = TsigGenerateWithProvider(m, tp, t.tsigRequestMAC, t.tsigTimersOnly)
	} else {
		out, err = m.Pack()
	}
	if err != nil {
		return err
	}
	_, err = t.Write(out)
	return err
}

func isSOAFirst(in *Msg) bool {
	return len(in.Answer) > 0 &&
		in.Answer[0].Header().Rrtype == TypeSOA
}

func isSOALast(in *Msg) bool {
	return len(in.Answer) > 0 &&
		in.Answer[len(in.Answer)-1].Header().Rrtype == TypeSOA
}

const errXFR = "bad xfr rcode: %d"
