package dns

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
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
	readBuf           []byte        // scratch for one frame, separate from the unsigned TSIG prefix
	TLS               *tls.Config   // If set, require TLS 1.3 or later and the "dot" ALPN protocol.
	MaxMessages       int           // Maximum number of inbound messages, zero for unlimited.
	MaxDuration       time.Duration // Overall timeout for inbound transfer I/O, zero for no overall timeout.

	mu     sync.Mutex
	done   <-chan struct{}
	cancel context.CancelFunc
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

func (t *Transfer) stopped() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

// Close stops an incoming transfer, including a pending dial or TLS handshake,
// and closes its connection. It also unblocks delivery if the caller has
// stopped reading from the channel returned by In. If the transfer was not
// complete, that channel still ends with an error.
func (t *Transfer) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cancel != nil {
		t.cancel()
	}
	if t.Conn == nil || t.Conn.Conn == nil {
		return nil
	}
	if err := t.Conn.Close(); !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// In performs an incoming transfer with the server in a.
// Read until the channel closes or call Close to stop the transfer early.
// Discard the transfer on any error. Wait for the channel to close before
// reusing the Transfer with a new connection.
//
// If you would like to set the source IP, or some other attribute
// of a Dialer for a Transfer, you can do so by specifying the attributes
// in the Transfer.Conn:
//
//	d := net.Dialer{LocalAddr: transfer_source}
//	con, err := d.Dial("tcp", master)
//	dnscon := &dns.Conn{Conn:con}
//	transfer = &dns.Transfer{Conn: dnscon}
//	channel, err := transfer.In(message, master)
func (t *Transfer) In(q *Msg, a string) (chan *Envelope, error) {
	if q == nil || len(q.Question) != 1 {
		return nil, &Error{"expected one transfer question"}
	}
	state := xfrState{id: q.Id, question: q.Question[0]}
	switch state.question.Qtype {
	case TypeAXFR:
	case TypeIXFR:
		// RFC 1995 §3. Only the serial in the request SOA is needed.
		if len(q.Ns) != 1 {
			return nil, ErrSoa
		}
		soa, ok := q.Ns[0].(*SOA)
		if !ok || soa == nil {
			return nil, ErrSoa
		}
		state.serial = soa.Serial
	default:
		return nil, &Error{"unsupported question type"}
	}

	var deadline time.Time
	if t.MaxDuration > 0 {
		deadline = time.Now().Add(t.MaxDuration)
	}
	if err := t.connect(a, deadline); err != nil {
		return nil, err
	}
	if err := t.SetWriteDeadline(xfrDeadline(t.WriteTimeout, deadline)); err != nil && t.MaxDuration > 0 {
		_ = t.Close()
		return nil, err
	}
	if err := t.WriteMsg(q); err != nil {
		_ = t.Close()
		return nil, err
	}

	// The slot guarantees delivery of the final error after Close.
	env := make(chan *Envelope, 1)
	go func() {
		err := t.receive(&state, deadline, env)
		t.tsigUnsignedBuf = nil
		t.readBuf = nil
		if err != nil && !t.send(env, &Envelope{Error: err}) {
			// RFC 5936 §6. An incomplete zone must not look complete.
			// Replace an envelope the caller has not taken.
			select {
			case <-env:
			default:
			}
			env <- &Envelope{Error: err}
		}
		// Channel closure signals that the connection is closed too.
		_ = t.Close()
		close(env)
	}()
	return env, nil
}

func xfrDeadline(timeout time.Duration, deadline time.Time) time.Time {
	if timeout == 0 {
		timeout = dnsTimeout
	}
	d := time.Now().Add(timeout)
	if !deadline.IsZero() && deadline.Before(d) {
		return deadline
	}
	return d
}

func (t *Transfer) connect(a string, deadline time.Time) error {
	t.mu.Lock()
	if t.done != nil && !t.stopped() {
		t.mu.Unlock()
		return &Error{"transfer already in progress"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.done, t.cancel = ctx.Done(), cancel
	conn := t.Conn
	t.mu.Unlock()

	if conn == nil {
		var err error
		conn, err = t.dial(ctx, a, deadline)
		if err != nil {
			cancel()
			return err
		}
	}
	if conn.Conn == nil {
		cancel()
		return ErrConnEmpty
	}
	if t.TLS != nil {
		if c, ok := conn.Conn.(interface{ HandshakeContext(context.Context) error }); ok {
			hsCtx := ctx
			var hsCancel context.CancelFunc
			if !deadline.IsZero() {
				hsCtx, hsCancel = context.WithDeadline(ctx, deadline)
			}
			err := c.HandshakeContext(hsCtx)
			if hsCancel != nil {
				hsCancel()
			}
			if err != nil {
				cancel()
				_ = conn.Close()
				return err
			}
		}
		// Offering dot does not guarantee that the server selected it.
		var state tls.ConnectionState
		if c, ok := conn.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
			state = c.ConnectionState()
		}
		if state.Version < tls.VersionTLS13 || state.NegotiatedProtocol != "dot" {
			cancel()
			_ = conn.Close()
			return &Error{"XoT requires TLS 1.3 or later and ALPN dot"}
		}
	}
	// Close may have interrupted dialing or the TLS handshake.
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return err
	}
	t.Conn = conn
	return nil
}

func (t *Transfer) dial(ctx context.Context, a string, deadline time.Time) (*Conn, error) {
	if !deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	c := Client{Net: "tcp", DialTimeout: t.DialTimeout}
	if t.TLS != nil {
		// RFC 9103 §§7.1–7.2. Clone shares the protocol slice.
		cfg := t.TLS.Clone()
		cfg.MinVersion = max(cfg.MinVersion, tls.VersionTLS13)
		if !slices.Contains(cfg.NextProtos, "dot") {
			cfg.NextProtos = append([]string{"dot"}, cfg.NextProtos...)
		}
		c.Net, c.TLSConfig = "tcp-tls", cfg
	}
	return c.DialContext(ctx, a)
}

func (t *Transfer) send(c chan<- *Envelope, e *Envelope) bool {
	// If a receiver starts draining after Close, both cases could be ready.
	if t.stopped() {
		return false
	}
	select {
	case <-t.done:
		return false
	case c <- e:
		return true
	}
}

func (t *Transfer) receive(state *xfrState, deadline time.Time, c chan<- *Envelope) error {
	signed := t.tsigProvider() != nil
	var ends []int
	readBy := xfrDeadline(t.ReadTimeout, deadline)
	for n := 0; ; n++ {
		if t.MaxMessages > 0 && n >= t.MaxMessages {
			return &Error{"transfer message limit exceeded"}
		}
		// ReadMsg clears the prefix on a successful signature. Buffering
		// the original frames bounds the backlog to 99 * MaxMsgSize bytes
		// even when compression would expand the records substantially.
		prefix := t.tsigUnsignedBuf
		var in *Msg
		err := t.SetReadDeadline(readBy)
		if err == nil || t.MaxDuration == 0 {
			in, err = t.ReadMsg()
		}
		if err != nil {
			if len(ends) != 0 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe)) {
				return ErrNoSig
			}
			return err
		}
		t.tsigTimersOnly = true
		last, err := state.accept(in)
		if err != nil {
			return err
		}
		if signed && !t.tsigLastMsgSigned {
			if last {
				return ErrNoSig
			}
			// ReadMsg enforces the limit in RFC 8945 §5.3.1.
			ends = append(ends, len(t.tsigUnsignedBuf))
		} else {
			if err := t.deliver(c, prefix, ends, in); err != nil {
				return err
			}
			ends = ends[:0]
			if last {
				return nil
			}
		}
		// Padding alone must not extend the idle timeout.
		if len(in.Answer) != 0 {
			readBy = xfrDeadline(t.ReadTimeout, deadline)
		}
	}
}

// All frames in the prefix passed strict decoding and framing checks on
// receipt. The current signature now authenticates them in wire order.
func (t *Transfer) deliver(c chan<- *Envelope, prefix []byte, ends []int, in *Msg) error {
	start := 0
	for _, end := range ends {
		var pending Msg
		if err := pending.Unpack(prefix[start:end]); err != nil {
			return err
		}
		if len(pending.Answer) != 0 && !t.send(c, &Envelope{RR: pending.Answer}) {
			return net.ErrClosed
		}
		start = end
	}
	if len(in.Answer) != 0 && !t.send(c, &Envelope{RR: in.Answer}) {
		return net.ErrClosed
	}
	return nil
}

type xfrPhase uint8

const (
	xfrOpening xfrPhase = iota
	xfrSecond
	xfrFull
	xfrDeleting
	xfrAdding
)

// SOAs are values because a receiver may modify records as soon as they
// are delivered. A difference sequence can span any number of messages.
type xfrState struct {
	id             uint16
	question       Question
	phase          xfrPhase
	serial         uint32
	opening, added SOA
}

func xfrCanonicalName(name string) string {
	if strings.Contains(name, `\`) {
		var buf [maxDomainNameWireOctets]byte
		if n, err := PackDomainName(name, buf[:], 0, nil, false); err == nil {
			if s, _, err := UnpackDomainName(buf[:n], 0); err == nil {
				name = s
			}
		}
	}
	return CanonicalName(name)
}

// accept validates a whole message before delivering any of its records.
// RFC 5936 §§2.2–2.2.4 and RFC 1035 §4.1.1 (Erratum 7587).
func (s *xfrState) accept(m *Msg) (bool, error) {
	if m.Id != s.id {
		return false, ErrId
	}
	if !m.Response || m.Opcode != OpcodeQuery || m.Truncated {
		return false, &Error{"invalid transfer response header"}
	}
	if m.Rcode != RcodeSuccess {
		return false, &Error{err: fmt.Sprintf(errXFR, m.Rcode)}
	}
	if len(m.Question) != 0 {
		q := m.Question[0]
		if q.Qtype != s.question.Qtype || q.Qclass != s.question.Qclass || xfrCanonicalName(q.Name) != xfrCanonicalName(s.question.Name) {
			return false, &Error{"transfer question mismatch"}
		}
	}
	if len(m.Answer) == 0 {
		if s.phase == xfrOpening {
			return false, ErrSoa
		}
		// RFC 9103 §7.9.1. Empty messages can pad a transfer. They count
		// towards MaxMessages and do not extend the idle timeout.
		return false, nil
	}
	for i, rr := range m.Answer {
		last, err := s.record(rr)
		if err != nil {
			return false, err
		}
		if last {
			if i != len(m.Answer)-1 {
				return false, &Error{"records after closing SOA"}
			}
			return true, nil
		}
	}
	return false, nil
}

// RFC 1995 §§2, 4 and RFC 5936 §2.2. An IXFR starts with the current
// SOA, then either a full zone or one or more old/new SOA pairs.
func (s *xfrState) record(rr RR) (bool, error) {
	soa, ok := rr.(*SOA)
	if !ok {
		switch s.phase {
		case xfrOpening:
			return false, ErrSoa
		case xfrSecond:
			s.phase = xfrFull
		}
		return false, nil
	}
	if soa.Hdr.Class != s.question.Qclass || xfrCanonicalName(soa.Hdr.Name) != xfrCanonicalName(s.question.Name) {
		return false, ErrSoa
	}
	switch s.phase {
	case xfrOpening:
		s.opening = *soa
		s.phase = xfrFull
		if s.question.Qtype == TypeIXFR {
			// RFC 1982 §3.2. Treat the undefined half-range as not newer.
			d := soa.Serial - s.serial
			if d == 0 || d >= 1<<31 {
				return true, nil
			}
			s.phase = xfrSecond
		}
	case xfrSecond:
		if soa.Serial == s.serial {
			s.phase = xfrDeleting
			break
		}
		fallthrough // An AXFR-style reply with only the two SOAs.
	case xfrFull:
		if !IsDuplicate(soa, &s.opening) {
			return false, ErrSoa
		}
		return true, nil
	case xfrDeleting:
		// Each delta must advance within the remaining serial interval.
		if d := soa.Serial - s.serial; d == 0 || d > s.opening.Serial-s.serial {
			return false, ErrSoa
		}
		if soa.Serial == s.opening.Serial && !IsDuplicate(soa, &s.opening) {
			return false, ErrSoa
		}
		s.added = *soa
		s.serial = soa.Serial
		s.phase = xfrAdding
	case xfrAdding:
		// The next deletion starts at the preceding addition, or the
		// repeated current SOA ends the entire sequence.
		if !IsDuplicate(soa, &s.added) {
			return false, ErrSoa
		}
		if s.serial == s.opening.Serial {
			return true, nil
		}
		s.phase = xfrDeleting
	}
	return false, nil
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

// The general RR decoders accept empty RDATA for dynamic updates and
// can stop on field boundaries. IXFR allows partial RRsets, not partial
// records (RFC 1995 §4, Erratum 3197).
func validXfrRdata(rr RR, msg []byte) bool {
	switch r := rr.(type) {
	case *A, *AAAA, *NS, *CNAME, *PTR, *TXT:
		// RFC 1035 §§3.3–3.4 and RFC 3596 §2.2.
		return rr.Header().Rdlength != 0
	case *MX:
		return r.Mx != "" // RFC 1035 §3.3.9
	case *SOA:
		// RFC 1035 §3.3.13. Two possibly compressed names and five integers.
		off, ok := skipName(msg, len(msg)-int(r.Hdr.Rdlength))
		if !ok {
			return false
		}
		off, ok = skipName(msg, off)
		return ok && off+5*4 == len(msg)
	case *TSIG:
		// RFC 8945 §4.2. Algorithm name, fixed fields, MAC and other data.
		off, ok := skipName(msg, len(msg)-int(r.Hdr.Rdlength))
		return ok && off+16+int(r.MACSize)+int(r.OtherLen) == len(msg)
	}
	return true
}

// ReadMsg reads a message from the transfer connection t.
// For TSIG transfers use In to receive only authenticated records. Unsigned
// intermediate messages returned by ReadMsg await the next signature.
func (t *Transfer) ReadMsg() (*Msg, error) {
	p, err := t.readFrame(t.readBuf, MaxMsgSize)
	if err != nil {
		return nil, err
	}
	t.readBuf = p
	p = slices.Clip(p)
	dh, off, err := unpackMsgHdr(p, 0)
	if err != nil {
		return nil, err
	}
	m := new(Msg)
	m.setHdr(dh)
	if err := m.unpack(dh, p, off, unpackTransfer); err != nil {
		return nil, err
	}
	if err := m.checkSections(dh); err != nil {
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
		if err := t.checkTsig(m); err != nil {
			return m, err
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
func (t *Transfer) WriteMsg(m *Msg) error {
	if !m.Response {
		// RFC 8945 §5.3.1: the first answer to each request must be signed,
		// even when the connection or the Transfer is reused.
		t.tsigTimersOnly = false
		t.tsigSignedFirst = false
		t.tsigLastMsgSigned = false
		t.tsigUnsignedCount = 0
		t.tsigUnsignedBuf = nil
	}
	return t.writeMsg(m, t.tsigProvider(), t.tsigTimersOnly)
}

func isSOAFirst(in *Msg) bool {
	return len(in.Answer) > 0 &&
		in.Answer[0].Header().Rrtype == TypeSOA
}

const errXFR = "bad xfr rcode: %d"
