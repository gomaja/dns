package dns

// A client implementation.

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	dnsTimeout     time.Duration = 2 * time.Second
	tcpIdleTimeout time.Duration = 8 * time.Second
)

func isPacketConn(c net.Conn) bool {
	if _, ok := c.(net.PacketConn); !ok {
		return false
	}

	if ua, ok := c.LocalAddr().(*net.UnixAddr); ok {
		return ua.Net == "unixgram" || ua.Net == "unixpacket"
	}

	return true
}

// A Conn represents a connection to a DNS server.
type Conn struct {
	net.Conn                         // a net.Conn holding the connection
	UDPSize        uint16            // minimum receive buffer for UDP messages
	TsigSecret     map[string]string // secret(s) for Tsig map[<zonename>]<base64 secret>, zonename must be in canonical form (lowercase, fqdn, see RFC 4034 Section 6.2)
	TsigProvider   TsigProvider      // An implementation of the TsigProvider interface. If defined it replaces TsigSecret and is used for all TSIG operations.
	tsigRequestMAC string
	tsigRequestKey string
	tsigRequestAlg string
}

func (co *Conn) tsigProvider() TsigProvider {
	if co.TsigProvider != nil {
		return co.TsigProvider
	}
	// tsigSecretProvider will return ErrSecret if co.TsigSecret is nil.
	return tsigSecretProvider(co.TsigSecret)
}

// A Client defines parameters for a DNS client.
type Client struct {
	Net       string      // if "tcp" or "tcp-tls" (DNS over TLS) a TCP query will be initiated, otherwise an UDP one (default is "" for UDP)
	UDPSize   uint16      // minimum receive buffer for UDP messages
	TLSConfig *tls.Config // TLS connection configuration
	Dialer    *net.Dialer // a net.Dialer used to set local address, timeouts and more
	// Timeout is a cumulative timeout for dial, write and read, defaults to 0 (disabled) - overrides DialTimeout, ReadTimeout,
	// WriteTimeout when non-zero. Can be overridden with net.Dialer.Timeout (see Client.ExchangeWithDialer and
	// Client.Dialer) or context.Context.Deadline (see ExchangeContext)
	Timeout      time.Duration
	DialTimeout  time.Duration     // net.DialTimeout, defaults to 2 seconds, or net.Dialer.Timeout if expiring earlier - overridden by Timeout when that value is non-zero
	ReadTimeout  time.Duration     // net.Conn.SetReadDeadline value for connections, defaults to 2 seconds - overridden by Timeout when that value is non-zero
	WriteTimeout time.Duration     // net.Conn.SetWriteDeadline value for connections, defaults to 2 seconds - overridden by Timeout when that value is non-zero
	TsigSecret   map[string]string // secret(s) for Tsig map[<zonename>]<base64 secret>, zonename must be in canonical form (lowercase, fqdn, see RFC 4034 Section 6.2)
	TsigProvider TsigProvider      // An implementation of the TsigProvider interface. If defined it replaces TsigSecret and is used for all TSIG operations.

	// SingleInflight previously serialised multiple concurrent queries for the
	// same Qname, Qtype and Qclass to ensure only one would be in flight at a
	// time.
	//
	// Deprecated: This is a no-op. Callers should implement their own in flight
	// query caching if needed. See github.com/miekg/dns/issues/1449.
	SingleInflight bool
}

// Exchange performs a synchronous UDP query. It sends the message m to the address
// contained in a and waits for a reply. Exchange does not retry a failed query, nor
// will it fall back to TCP in case of truncation.
// See client.Exchange for more information on setting larger buffer sizes.
func Exchange(m *Msg, a string) (r *Msg, err error) {
	client := Client{Net: "udp"}
	r, _, err = client.Exchange(m, a)
	return r, err
}

func (c *Client) dialTimeout() time.Duration {
	if c.Timeout != 0 {
		return c.Timeout
	}
	if c.DialTimeout != 0 {
		return c.DialTimeout
	}
	return dnsTimeout
}

func (c *Client) readTimeout() time.Duration {
	if c.Timeout != 0 {
		return c.Timeout
	}
	if c.ReadTimeout != 0 {
		return c.ReadTimeout
	}
	return dnsTimeout
}

func (c *Client) writeTimeout() time.Duration {
	if c.Timeout != 0 {
		return c.Timeout
	}
	if c.WriteTimeout != 0 {
		return c.WriteTimeout
	}
	return dnsTimeout
}

// Dial connects to the address on the named network.
func (c *Client) Dial(address string) (conn *Conn, err error) {
	return c.DialContext(context.Background(), address)
}

// DialContext connects to the address on the named network, with a context.Context.
func (c *Client) DialContext(ctx context.Context, address string) (conn *Conn, err error) {
	// create a new dialer with the appropriate timeout
	var d net.Dialer
	if c.Dialer == nil {
		d = net.Dialer{Timeout: c.getTimeoutForRequest(c.dialTimeout())}
	} else {
		d = *c.Dialer
	}

	network := c.Net
	if network == "" {
		network = "udp"
	}

	useTLS := strings.HasPrefix(network, "tcp") && strings.HasSuffix(network, "-tls")

	conn = new(Conn)
	if useTLS {
		network = strings.TrimSuffix(network, "-tls")

		tlsDialer := tls.Dialer{
			NetDialer: &d,
			Config:    c.TLSConfig,
		}
		conn.Conn, err = tlsDialer.DialContext(ctx, network, address)
	} else {
		conn.Conn, err = d.DialContext(ctx, network, address)
	}
	if err != nil {
		return nil, err
	}
	conn.UDPSize = c.UDPSize
	return conn, nil
}

// Exchange performs a synchronous query. It sends the message m to the address
// contained in a and waits for a reply. Basic use pattern with a *dns.Client:
//
//	c := new(dns.Client)
//	in, rtt, err := c.Exchange(message, "127.0.0.1:53")
//
// Exchange does not retry a failed query, nor will it fall back to TCP in
// case of truncation.
// It is up to the caller to create a message that allows for larger responses to be
// returned. Specifically this means adding an EDNS0 OPT RR that will advertise a larger
// buffer, see SetEdns0. Messages without an OPT RR will fallback to the historic limit
// of 512 bytes
// To specify a local address or a timeout, the caller has to set the `Client.Dialer`
// attribute appropriately
func (c *Client) Exchange(m *Msg, address string) (r *Msg, rtt time.Duration, err error) {
	co, err := c.Dial(address)

	if err != nil {
		return nil, 0, err
	}
	defer co.Close()
	return c.ExchangeWithConn(m, co)
}

// ExchangeWithConn has the same behavior as Exchange, just with a predetermined connection
// that will be used instead of creating a new one.
// Usage pattern with a *dns.Client:
//
//	c := new(dns.Client)
//	// connection management logic goes here
//
//	conn := c.Dial(address)
//	in, rtt, err := c.ExchangeWithConn(message, conn)
//
// This allows users of the library to implement their own connection management,
// as opposed to Exchange, which will always use new connections and incur the added overhead
// that entails when using "tcp" and especially "tcp-tls" clients.
func (c *Client) ExchangeWithConn(m *Msg, conn *Conn) (r *Msg, rtt time.Duration, err error) {
	return c.ExchangeWithConnContext(context.Background(), m, conn)
}

// ExchangeWithConnContext is like ExchangeWithConn but also observes context
// cancellation and deadlines. It sets deadlines on co and requires exclusive
// use of co during the exchange. Cancellation does not close co, but a TCP or
// TLS co may then hold a late or partial reply and must not be reused.
func (c *Client) ExchangeWithConnContext(ctx context.Context, m *Msg, co *Conn) (r *Msg, rtt time.Duration, err error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	opt := m.IsEdns0()
	// If EDNS0 is used use that for size.
	if opt != nil && opt.UDPSize() >= MinMsgSize {
		co.UDPSize = opt.UDPSize()
	}
	// Otherwise use the client's configured UDP size.
	if opt == nil && c.UDPSize >= MinMsgSize {
		co.UDPSize = c.UDPSize
	}

	// write with the appropriate write timeout
	t := time.Now()
	writeDeadline := t.Add(c.getTimeoutForRequest(c.writeTimeout()))
	readDeadline := t.Add(c.getTimeoutForRequest(c.readTimeout()))
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		if deadline.Before(writeDeadline) {
			writeDeadline = deadline
		}
		if deadline.Before(readDeadline) {
			readDeadline = deadline
		}
	}
	_ = co.SetWriteDeadline(writeDeadline)
	_ = co.SetReadDeadline(readDeadline)

	if ctx.Done() != nil {
		done := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			_ = co.SetDeadline(time.Unix(1, 0))
			close(done)
		})
		defer func() {
			if !stop() {
				// Wait for SetDeadline before handing the connection back.
				<-done
				_ = co.SetDeadline(time.Time{})
				if err != nil && r == nil {
					err = ctx.Err()
				}
			} else if hasDeadline && errors.Is(err, os.ErrDeadlineExceeded) && !time.Now().Before(deadline) {
				// The socket timer can fire just before the context timer.
				_ = co.SetDeadline(time.Time{})
				err = context.DeadlineExceeded
			}
		}()
	}

	co.TsigSecret, co.TsigProvider = c.TsigSecret, c.TsigProvider

	if err = co.WriteMsg(m); err != nil {
		return nil, 0, err
	}

	if isPacketConn(co.Conn) {
		r, err = co.readUDPResponse(m.Id)
	} else {
		r, err = co.ReadMsg()
	}
	if err == nil {
		err = checkResponse(m, r)
	}
	rtt = time.Since(t)
	return r, rtt, err
}

func checkResponse(q, r *Msg) error {
	switch {
	case r.Id != q.Id:
		return ErrId
	case !r.Response:
		return &Error{err: "not a response"}
	case !matchQuestion(q, r):
		return ErrQuestion
	}
	return nil
}

// RFC 5452 §9.1 and RFC 7766 §7 require matching the question, including
// the class and type. RFC 9619 §4 limits QUERY to at most one question.
func matchQuestion(q, r *Msg) bool {
	if len(r.Question) == 0 && len(q.Question) != 0 {
		return canOmitQuestion(q, r)
	}
	if len(q.Question) != len(r.Question) || (q.Opcode == OpcodeQuery && len(r.Question) > 1) {
		return false
	}
	for i, want := range q.Question {
		got := r.Question[i]
		if want.Qtype != got.Qtype || want.Qclass != got.Qclass || !matchQuestionName(want.Name, got.Name) {
			return false
		}
	}
	return true
}

// Some servers reject a request before decoding its question. As a
// compatibility exception, accept only the diagnostics below, without
// resource data. NOERROR, NXDOMAIN and SERVFAIL replies to ordinary queries
// must echo the question.
func canOmitQuestion(q, r *Msg) bool {
	if len(r.Answer) != 0 || len(r.Ns) != 0 {
		return false
	}
	// Allow one OPT (required for BADVERS, RFC 6891 §§6.1.1, 6.1.3)
	// and a verified final TSIG (RFC 8945 §§5.3.2, 5.4).
	extra := len(r.Extra)
	if r.IsTsig() != nil {
		extra--
	}
	if extra > 1 || (extra == 1 && r.IsEdns0() == nil) {
		return false
	}
	// UPDATE may omit the entire Zone section (RFC 2136 §3.8).
	if q.Opcode == OpcodeUpdate && r.Opcode == OpcodeUpdate {
		return true
	}
	switch r.Rcode {
	case RcodeFormatError, RcodeNotImplemented, RcodeRefused, RcodeBadVers, RcodeNotAuth:
		return true
	}
	return false
}

func matchQuestionName(want, got string) bool {
	// RFC 4343 §§2–3: fold ASCII letters only. Unpack normalizes escapes,
	// so a query spelled with e.g. \046 may come back as \. (Erratum 2647).
	if equal(want, got) {
		return true
	}
	var wire [maxDomainNameWireOctets]byte
	n, err := PackDomainName(want, wire[:], 0, nil, false)
	if err != nil {
		return false
	}
	name, _, err := UnpackDomainName(wire[:n], 0)
	return err == nil && equal(name, got)
}

// ReadMsg reads a message from the connection co.
// It verifies any TSIG and requires a matching TSIG after a signed request.
// This method always tries to return the message, however if an
// error is returned there are no guarantees that the returned message is a
// valid representation of the packet read.
func (co *Conn) ReadMsg() (*Msg, error) {
	p, err := co.ReadMsgHeader(nil)
	if err != nil {
		return nil, err
	}
	m := new(Msg)
	if err := m.Unpack(p); err != nil {
		return m, err
	}
	return m, co.verifyResponseTsig(m, p)
}

func (co *Conn) readUDPResponse(id uint16) (*Msg, error) {
	p := make([]byte, max(co.UDPSize, MinMsgSize))
	for {
		n, err := co.Conn.Read(p)
		if err != nil {
			return nil, err
		}
		// RFC 1035 §§4.1.1 (Erratum 7587), 7.3. Discard stray datagrams
		// before parsing their bodies or checking a different request's MAC.
		if n < headerSize || binary.BigEndian.Uint16(p[:2]) != id || p[2]&0x80 == 0 {
			continue
		}
		m := new(Msg)
		if err := m.Unpack(p[:n]); err != nil {
			return m, err
		}
		// Preserve the client's immediate TSIG error on a matching reply.
		// RFC 8945 §5.4 recommends continuing to wait on verification failure.
		return m, co.verifyResponseTsig(m, p[:n])
	}
}

func (co *Conn) verifyResponseTsig(m *Msg, p []byte) error {
	if err := co.checkTsig(m); err != nil {
		return err
	}
	if m.IsTsig() != nil {
		return TsigVerifyWithProvider(p, co.tsigProvider(), co.tsigRequestMAC, false)
	}
	return nil
}

// RFC 8945 §§5.3–5.4: a signed request requires an answer signed with
// the same key and algorithm, even when other keys are configured.
func (co *Conn) checkTsig(m *Msg) error {
	if co.tsigRequestKey == "" {
		return nil
	}
	ts := m.IsTsig()
	if ts == nil {
		return ErrNoSig
	}
	if CanonicalName(ts.Hdr.Name) != co.tsigRequestKey {
		return ErrKey
	}
	if CanonicalName(ts.Algorithm) != co.tsigRequestAlg {
		return ErrKeyAlg
	}
	return nil
}

// ReadMsgHeader reads a DNS message, parses and populates hdr (when hdr is not nil).
// Returns message as a byte slice to be parsed with Msg.Unpack later on.
// Note that error handling on the message body is not possible as only the header is parsed.
func (co *Conn) ReadMsgHeader(hdr *Header) ([]byte, error) {
	p, err := co.readFrame(nil, max(int(co.UDPSize), MinMsgSize))
	if err != nil {
		return nil, err
	}
	if len(p) < headerSize {
		return nil, ErrShortRead
	}

	if hdr != nil {
		dh, _, err := unpackMsgHdr(p, 0)
		if err != nil {
			return nil, err
		}
		*hdr = dh
	}
	return p, nil
}

// readFrame can reuse scratch space for a series of transfer messages.
// ReadMsgHeader passes nil because its caller owns the wire bytes.
func (co *Conn) readFrame(buf []byte, udpSize int) ([]byte, error) {
	if co.Conn == nil {
		return nil, ErrConnEmpty
	}
	packet := isPacketConn(co.Conn)
	size := udpSize
	if !packet {
		var err error
		size, err = readTCPSize(co.Conn)
		if err != nil {
			return nil, err
		}
	}
	if cap(buf) < size {
		buf = make([]byte, size)
	}
	buf = buf[:size]
	if packet {
		n, err := co.Conn.Read(buf)
		return buf[:n], err
	}
	_, err := io.ReadFull(co.Conn, buf)
	return buf, err
}

// RFC 7766 §8. The two length octets can arrive in separate reads.
func readTCPSize(r io.Reader) (int, error) {
	var prefix [2]byte
	_, err := io.ReadFull(r, prefix[:])
	return int(binary.BigEndian.Uint16(prefix[:])), err
}

// Read implements the net.Conn read method.
func (co *Conn) Read(p []byte) (n int, err error) {
	if co.Conn == nil {
		return 0, ErrConnEmpty
	}

	if isPacketConn(co.Conn) {
		// UDP connection
		return co.Conn.Read(p)
	}

	length, err := readTCPSize(co.Conn)
	if err != nil {
		return 0, err
	}
	if length > len(p) {
		return 0, io.ErrShortBuffer
	}

	return io.ReadFull(co.Conn, p[:length])
}

// WriteMsg sends a message through the connection co.
// If the message m contains a TSIG record the transaction
// signature is calculated.
func (co *Conn) WriteMsg(m *Msg) error {
	return co.writeMsg(m, co.tsigProvider(), false)
}

func (co *Conn) writeMsg(m *Msg, provider TsigProvider, timersOnly bool) (err error) {
	var out []byte
	if ts := m.IsTsig(); ts != nil {
		if provider == nil {
			return ErrSecret
		}
		// Sign a copy. The signer strips the TSIG and fills in its fields,
		// and m must stay intact for retries and concurrent sends.
		signed, stub := *m, *ts
		if !m.Response {
			// RFC 8945 §§4.2, 5.1: each request starts a new MAC chain, and
			// its Original ID is its own message ID.
			co.tsigRequestMAC = ""
			co.tsigRequestKey = CanonicalName(ts.Hdr.Name)
			co.tsigRequestAlg = CanonicalName(ts.Algorithm)
			timersOnly = false
			stub.OrigId = m.Id
		}
		signed.Extra = append(slices.Clone(m.Extra[:len(m.Extra)-1]), &stub)
		out, co.tsigRequestMAC, err = TsigGenerateWithProvider(&signed, provider, co.tsigRequestMAC, timersOnly)
	} else {
		if !m.Response && (co.tsigRequestKey != "" || co.tsigRequestMAC != "") {
			co.tsigRequestKey, co.tsigRequestAlg, co.tsigRequestMAC = "", "", ""
		}
		out, err = m.Pack()
	}
	if err != nil {
		return err
	}
	_, err = co.Write(out)
	return err
}

// Write implements the net.Conn Write method.
func (co *Conn) Write(p []byte) (int, error) {
	if len(p) > MaxMsgSize {
		return 0, &Error{err: "message too large"}
	}

	if isPacketConn(co.Conn) {
		return co.Conn.Write(p)
	}

	msg := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(msg, uint16(len(p)))
	copy(msg[2:], p)
	return co.Conn.Write(msg)
}

// Return the appropriate timeout for a specific request
func (c *Client) getTimeoutForRequest(timeout time.Duration) time.Duration {
	var requestTimeout time.Duration
	if c.Timeout != 0 {
		requestTimeout = c.Timeout
	} else {
		requestTimeout = timeout
	}
	// net.Dialer.Timeout has priority if smaller than the timeouts computed so
	// far
	if c.Dialer != nil && c.Dialer.Timeout != 0 {
		if c.Dialer.Timeout < requestTimeout {
			requestTimeout = c.Dialer.Timeout
		}
	}
	return requestTimeout
}

// Dial connects to the address on the named network.
func Dial(network, address string) (conn *Conn, err error) {
	conn = new(Conn)
	conn.Conn, err = net.Dial(network, address)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// ExchangeContext performs a synchronous UDP query, like Exchange. It
// additionally observes context cancellation and deadlines.
func ExchangeContext(ctx context.Context, m *Msg, a string) (r *Msg, err error) {
	client := Client{Net: "udp"}
	r, _, err = client.ExchangeContext(ctx, m, a)
	// ignoring rtt to leave the original ExchangeContext API unchanged, but
	// this function will go away
	return r, err
}

// ExchangeConn performs a synchronous query. It sends the message m via the connection
// c and waits for a reply. The connection c is not closed by ExchangeConn.
// Deprecated: This function is going away, but can easily be mimicked:
//
//	co := &dns.Conn{Conn: c} // c is your net.Conn
//	co.WriteMsg(m)
//	in, _  := co.ReadMsg()
//	co.Close()
func ExchangeConn(c net.Conn, m *Msg) (r *Msg, err error) {
	println("dns: ExchangeConn: this function is deprecated")
	co := new(Conn)
	co.Conn = c
	if err = co.WriteMsg(m); err != nil {
		return nil, err
	}
	r, err = co.ReadMsg()
	if err == nil {
		err = checkResponse(m, r)
	}
	return r, err
}

// DialTimeout acts like Dial but takes a timeout.
func DialTimeout(network, address string, timeout time.Duration) (conn *Conn, err error) {
	client := Client{Net: network, Dialer: &net.Dialer{Timeout: timeout}}
	return client.Dial(address)
}

// DialWithTLS connects to the address on the named network with TLS.
func DialWithTLS(network, address string, tlsConfig *tls.Config) (conn *Conn, err error) {
	if !strings.HasSuffix(network, "-tls") {
		network += "-tls"
	}
	client := Client{Net: network, TLSConfig: tlsConfig}
	return client.Dial(address)
}

// DialTimeoutWithTLS acts like DialWithTLS but takes a timeout.
func DialTimeoutWithTLS(network, address string, tlsConfig *tls.Config, timeout time.Duration) (conn *Conn, err error) {
	if !strings.HasSuffix(network, "-tls") {
		network += "-tls"
	}
	client := Client{Net: network, Dialer: &net.Dialer{Timeout: timeout}, TLSConfig: tlsConfig}
	return client.Dial(address)
}

// ExchangeContext acts like Exchange, but honors context cancellation
// and deadlines. If there is both a context deadline and a configured
// timeout on the client, the earliest of the two takes effect.
func (c *Client) ExchangeContext(ctx context.Context, m *Msg, a string) (r *Msg, rtt time.Duration, err error) {
	conn, err := c.DialContext(ctx, a)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		// The socket timer can fire just before the context timer.
		var ne net.Error
		if deadline, ok := ctx.Deadline(); ok && errors.As(err, &ne) && ne.Timeout() && !time.Now().Before(deadline) {
			return nil, 0, context.DeadlineExceeded
		}
		return nil, 0, err
	}
	defer conn.Close()

	return c.ExchangeWithConnContext(ctx, m, conn)
}
