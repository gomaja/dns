// DNS server implementation.

package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// Default maximum number of TCP queries before we close the socket.
const maxTCPQueries = 128

// aLongTimeAgo is a non-zero time, far in the past, used for
// immediate cancellation of network operations.
var aLongTimeAgo = time.Unix(1, 0)

// Handler is implemented by any value that implements ServeDNS.
type Handler interface {
	ServeDNS(w ResponseWriter, r *Msg)
}

// The HandlerFunc type is an adapter to allow the use of
// ordinary functions as DNS handlers.  If f is a function
// with the appropriate signature, HandlerFunc(f) is a
// Handler object that calls f.
type HandlerFunc func(ResponseWriter, *Msg)

// ServeDNS calls f(w, r).
func (f HandlerFunc) ServeDNS(w ResponseWriter, r *Msg) {
	f(w, r)
}

// A ResponseWriter interface is used by an DNS handler to
// construct an DNS response.
type ResponseWriter interface {
	// LocalAddr returns the net.Addr of the server
	LocalAddr() net.Addr
	// RemoteAddr returns the net.Addr of the client that sent the current request.
	RemoteAddr() net.Addr
	// WriteMsg writes a reply back to the client.
	WriteMsg(*Msg) error
	// Write writes a raw buffer back to the client.
	Write([]byte) (int, error)
	// Close closes the connection.
	Close() error
	// TsigStatus returns the TSIG verification error, or nil for a verified
	// or unsigned request. A signed request without a provider or secrets
	// returns ErrSecret.
	TsigStatus() error
	// TsigTimersOnly sets the tsig timers only boolean.
	TsigTimersOnly(bool)
	// Hijack lets the caller take over the connection.
	// After a call to Hijack(), the DNS package will not do anything with the connection.
	Hijack()
}

// A ConnectionStater interface is used by a DNS Handler to access TLS connection state
// when available.
type ConnectionStater interface {
	ConnectionState() *tls.ConnectionState
}

type response struct {
	closed         bool // connection has been closed
	hijacked       bool // connection has been hijacked by handler
	tsigTimersOnly bool
	tsigStatus     error
	tsigRequestMAC string
	tsigProvider   TsigProvider
	udp            net.PacketConn // i/o connection if UDP was used
	tcp            net.Conn       // i/o connection if TCP was used
	server         *Server        // tracks the TCP connection until Close or Hijack
	writeTimeout   time.Duration  // fixed before handing the writer to the handler
	udpSession     *SessionUDP    // oob data to get egress interface right
	pcSession      net.Addr       // address to use when writing to a generic net.PacketConn
	writer         Writer         // writer to output the raw DNS bits
}

// handleRefused returns a HandlerFunc that returns REFUSED for every request it gets.
func handleRefused(w ResponseWriter, r *Msg) {
	m := new(Msg)
	m.SetRcode(r, RcodeRefused)
	w.WriteMsg(m)
}

// HandleFailed returns a HandlerFunc that returns SERVFAIL for every request it gets.
// Deprecated: This function is going away.
func HandleFailed(w ResponseWriter, r *Msg) {
	m := new(Msg)
	m.SetRcode(r, RcodeServerFailure)
	// does not matter if this write fails
	w.WriteMsg(m)
}

// ListenAndServe Starts a server on address and network specified Invoke handler
// for incoming queries.
func ListenAndServe(addr string, network string, handler Handler) error {
	server := &Server{Addr: addr, Net: network, Handler: handler}
	return server.ListenAndServe()
}

// ListenAndServeTLS acts like http.ListenAndServeTLS, more information in
// http://golang.org/pkg/net/http/#ListenAndServeTLS
func ListenAndServeTLS(addr, certFile, keyFile string, handler Handler) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}

	config := tls.Config{
		Certificates: []tls.Certificate{cert},
	}

	server := &Server{
		Addr:      addr,
		Net:       "tcp-tls",
		TLSConfig: &config,
		Handler:   handler,
	}

	return server.ListenAndServe()
}

// ActivateAndServe activates a server with a listener from systemd,
// l and p should not both be non-nil.
// If both l and p are not nil only p will be used.
// Invoke handler for incoming queries.
func ActivateAndServe(l net.Listener, p net.PacketConn, handler Handler) error {
	server := &Server{Listener: l, PacketConn: p, Handler: handler}
	return server.ActivateAndServe()
}

// Writer writes raw DNS messages; each call to Write should send an entire message.
type Writer interface {
	io.Writer
}

// Reader reads raw DNS messages; each call to ReadTCP or ReadUDP should return an entire message.
type Reader interface {
	// ReadTCP reads a raw message from a TCP connection. Implementations may alter
	// connection properties, for example the read-deadline.
	ReadTCP(conn net.Conn, timeout time.Duration) ([]byte, error)
	// ReadUDP reads a raw message from a UDP connection. Implementations may alter
	// connection properties, for example the read-deadline.
	ReadUDP(conn *net.UDPConn, timeout time.Duration) ([]byte, *SessionUDP, error)
}

// PacketConnReader is an optional interface that Readers can implement to support using generic net.PacketConns.
type PacketConnReader interface {
	Reader

	// ReadPacketConn reads a raw message from a generic net.PacketConn UDP connection. Implementations may
	// alter connection properties, for example the read-deadline.
	ReadPacketConn(conn net.PacketConn, timeout time.Duration) ([]byte, net.Addr, error)
}

// defaultReader is an adapter for the Server struct that implements the Reader and
// PacketConnReader interfaces using the readTCP, readUDP and readPacketConn funcs
// of the embedded Server.
type defaultReader struct {
	*Server
}

var _ PacketConnReader = defaultReader{}

func (dr defaultReader) ReadTCP(conn net.Conn, timeout time.Duration) ([]byte, error) {
	return dr.readTCP(conn, timeout)
}

func (dr defaultReader) ReadUDP(conn *net.UDPConn, timeout time.Duration) ([]byte, *SessionUDP, error) {
	return dr.readUDP(conn, timeout)
}

func (dr defaultReader) ReadPacketConn(conn net.PacketConn, timeout time.Duration) ([]byte, net.Addr, error) {
	return dr.readPacketConn(conn, timeout)
}

// DecorateReader is a decorator hook for extending or supplanting the functionality of a Reader.
// Implementations should never return a nil Reader.
// Readers should also implement the optional PacketConnReader interface.
// PacketConnReader is required to use a generic net.PacketConn.
type DecorateReader func(Reader) Reader

// DecorateWriter is a decorator hook for extending or supplanting the functionality of a Writer.
// Implementations should never return a nil Writer.
type DecorateWriter func(Writer) Writer

// MsgInvalidFunc observes malformed messages and unsupported EDNS versions.
// Each message accepted by MsgAcceptFunc is passed to exactly one of
// MsgInvalidFunc or the Handler. Short headers go directly to MsgInvalidFunc.
type MsgInvalidFunc func(m []byte, err error)

var DefaultMsgInvalidFunc MsgInvalidFunc = defaultMsgInvalidFunc

func defaultMsgInvalidFunc(m []byte, err error) {}

// A Server defines parameters for running an DNS server.
type Server struct {
	// Address to listen on, ":dns" if empty.
	Addr string
	// if "tcp" or "tcp-tls" (DNS over TLS) it will invoke a TCP listener, otherwise an UDP one
	Net string
	// TCP Listener to use, this is to aid in systemd's socket activation.
	Listener net.Listener
	// TLS connection configuration
	TLSConfig *tls.Config
	// UDP "Listener" to use, this is to aid in systemd's socket activation.
	PacketConn net.PacketConn
	// Handler to invoke, dns.DefaultServeMux if nil.
	Handler Handler
	// Default buffer size to use to read incoming UDP messages. If not set
	// it defaults to MinMsgSize (512 B).
	UDPSize int
	// UDP payload size advertised in server-generated EDNS error replies.
	// If zero, UDPSize clamped to [MinMsgSize, DefaultMsgSize] is used.
	// Values below MinMsgSize are clamped to MinMsgSize. This does not change the read buffer.
	EDNS0UDPSize uint16
	// The net.Conn.SetReadTimeout value for new connections, defaults to 2 * time.Second.
	ReadTimeout time.Duration
	// Timeout for each TCP or TLS response write, defaulting to 2 seconds.
	// A negative value disables the write deadline. UDP responses share a
	// socket and have no per-response write deadline.
	WriteTimeout time.Duration
	// TCP idle timeout for multiple queries, if nil, defaults to 8 * time.Second (RFC 7766 §6.2.3).
	IdleTimeout func() time.Duration
	// An implementation of the TsigProvider interface. If defined it replaces TsigSecret and is used for all TSIG operations.
	TsigProvider TsigProvider
	// Secret(s) for Tsig map[<zonename>]<base64 secret>. The zonename must be in canonical form (lowercase, fqdn, see RFC 4034 Section 6.2).
	TsigSecret map[string]string
	// If NotifyStartedFunc is set it is called once the server has started listening.
	NotifyStartedFunc func()
	// DecorateReader is optional, allows customization of the process that reads raw DNS messages.
	// The decorated reader must not mutate the data read from the conn.
	DecorateReader DecorateReader
	// DecorateWriter is optional, allows customization of the process that writes raw DNS messages.
	DecorateWriter DecorateWriter
	// Maximum number of TCP queries before we close the socket. Default is maxTCPQueries (unlimited if -1).
	MaxTCPQueries int
	// Whether to set the SO_REUSEPORT socket option, allowing multiple listeners to be bound to a single address.
	// It is only supported on certain GOOSes and when using ListenAndServe.
	ReusePort bool
	// Whether to set the SO_REUSEADDR socket option, allowing multiple listeners to be bound to a single address.
	// Crucially this allows binding when an existing server is listening on `0.0.0.0` or `::`.
	// It is only supported on certain GOOSes and when using ListenAndServe.
	ReuseAddr bool
	// AcceptMsgFunc will check the incoming message and will reject it early in the process.
	// By default DefaultMsgAcceptFunc will be used.
	MsgAcceptFunc MsgAcceptFunc
	// MsgInvalidFunc is called for messages that fail parsing or request validation.
	MsgInvalidFunc MsgInvalidFunc

	// Shutdown handling
	lock     sync.RWMutex
	started  bool          // accepting requests
	shutdown chan struct{} // closed when shutdown starts
	done     chan struct{} // non-nil until serving and all handlers have finished
	conns    map[net.Conn]struct{}

	// A pool for UDP message buffers.
	udpPool sync.Pool
}

func (srv *Server) tsigProvider() TsigProvider {
	if srv.TsigProvider != nil {
		return srv.TsigProvider
	}
	if srv.TsigSecret != nil {
		return tsigSecretProvider(srv.TsigSecret)
	}
	return nil
}

func (srv *Server) isStarted() bool {
	srv.lock.RLock()
	started := srv.started
	srv.lock.RUnlock()
	return started
}

func makeUDPBuffer(size int) func() any {
	return func() any {
		m := make([]byte, size)
		return &m
	}
}

// start is called under srv.lock once a listener is available.
func (srv *Server) start() {
	srv.started = true
	srv.shutdown = make(chan struct{})
	srv.done = make(chan struct{})
	srv.conns = make(map[net.Conn]struct{})

	if srv.UDPSize == 0 {
		srv.UDPSize = MinMsgSize
	}
	if srv.MsgAcceptFunc == nil {
		srv.MsgAcceptFunc = DefaultMsgAcceptFunc
	}
	if srv.MsgInvalidFunc == nil {
		srv.MsgInvalidFunc = DefaultMsgInvalidFunc
	}
	if srv.Handler == nil {
		srv.Handler = DefaultServeMux
	}

	srv.udpPool.New = makeUDPBuffer(srv.UDPSize)
}

// Keep this run's state until its handlers exit, even if ShutdownContext
// has already returned. A failed activation must also release this state.
func (srv *Server) finish() {
	srv.lock.Lock()
	srv.started = false
	close(srv.done)
	srv.done = nil
	srv.lock.Unlock()
}

func unlockOnce(l sync.Locker) func() {
	var once sync.Once
	return func() { once.Do(l.Unlock) }
}

// ListenAndServe starts a nameserver on the configured address in *Server.
func (srv *Server) ListenAndServe() error {
	unlock := unlockOnce(&srv.lock)
	srv.lock.Lock()
	defer unlock()

	if srv.done != nil {
		return &Error{err: "server already started"}
	}

	addr := srv.Addr
	if addr == "" {
		addr = ":domain"
	}

	switch srv.Net {
	case "tcp", "tcp4", "tcp6":
		l, err := listenTCP(srv.Net, addr, srv.ReusePort, srv.ReuseAddr)
		if err != nil {
			return err
		}
		srv.Listener = l
		srv.start()
		unlock()
		return srv.serveTCP(l)
	case "tcp-tls", "tcp4-tls", "tcp6-tls":
		if srv.TLSConfig == nil || (len(srv.TLSConfig.Certificates) == 0 && srv.TLSConfig.GetCertificate == nil) {
			return errors.New("neither Certificates nor GetCertificate set in config")
		}
		network := strings.TrimSuffix(srv.Net, "-tls")
		l, err := listenTCP(network, addr, srv.ReusePort, srv.ReuseAddr)
		if err != nil {
			return err
		}
		l = tls.NewListener(l, srv.TLSConfig)
		srv.Listener = l
		srv.start()
		unlock()
		return srv.serveTCP(l)
	case "udp", "udp4", "udp6":
		l, err := listenUDP(srv.Net, addr, srv.ReusePort, srv.ReuseAddr)
		if err != nil {
			return err
		}
		u := l.(*net.UDPConn)
		if e := setUDPSocketOptions(u); e != nil {
			u.Close()
			return e
		}
		srv.PacketConn = l
		srv.start()
		unlock()
		return srv.serveUDP(u)
	}
	return &Error{err: "bad network"}
}

// ActivateAndServe starts a nameserver with the PacketConn or Listener
// configured in *Server. Its main use is to start a server from systemd.
func (srv *Server) ActivateAndServe() error {
	unlock := unlockOnce(&srv.lock)
	srv.lock.Lock()
	defer unlock()

	if srv.done != nil {
		return &Error{err: "server already started"}
	}

	if srv.PacketConn != nil {
		// Check PacketConn interface's type is valid and value
		// is not nil
		if t, ok := srv.PacketConn.(*net.UDPConn); ok && t != nil {
			if e := setUDPSocketOptions(t); e != nil {
				return e
			}
		}
		srv.start()
		unlock()
		return srv.serveUDP(srv.PacketConn)
	}
	if srv.Listener != nil {
		srv.start()
		unlock()
		return srv.serveTCP(srv.Listener)
	}
	return &Error{err: "bad listeners"}
}

// Shutdown shuts down a server. After a call to Shutdown, ListenAndServe and
// ActivateAndServe will return.
func (srv *Server) Shutdown() error {
	return srv.ShutdownContext(context.Background())
}

// ShutdownContext shuts down a server. After a call to ShutdownContext,
// ListenAndServe and ActivateAndServe will return.
//
// If ctx expires before the handlers finish, ShutdownContext closes the
// remaining server-owned connections and returns ctx.Err().
func (srv *Server) ShutdownContext(ctx context.Context) error {
	srv.lock.Lock()
	if !srv.started {
		srv.lock.Unlock()
		return &Error{err: "server not started"}
	}

	srv.started = false
	close(srv.shutdown)
	done, pc, listener := srv.done, srv.PacketConn, srv.Listener
	conns := srv.conns
	srv.lock.Unlock()

	if pc != nil {
		_ = pc.SetReadDeadline(aLongTimeAgo)
	}

	if listener != nil {
		_ = listener.Close()
	}

	// Let in-flight handlers finish writing during graceful shutdown.
	srv.lock.RLock()
	for rw := range conns {
		_ = rw.SetReadDeadline(aLongTimeAgo)
	}
	srv.lock.RUnlock()

	if testShutdownNotify != nil {
		testShutdownNotify.Broadcast()
	}

	var ctxErr error
	select {
	case <-done:
	case <-ctx.Done():
		ctxErr = ctx.Err()
		// A handler may have hijacked its connection while we waited.
		srv.lock.RLock()
		remaining := make([]net.Conn, 0, len(conns))
		for rw := range conns {
			remaining = append(remaining, rw)
		}
		srv.lock.RUnlock()

		// Interrupt all blocked I/O before any potentially blocking Close.
		for _, rw := range remaining {
			_ = rw.SetDeadline(aLongTimeAgo)
		}
		for _, rw := range remaining {
			// During graceful shutdown tls.Conn.Close can extend the write
			// deadline to send close_notify (RFC 9846 §6.1). Once the
			// context expires, abort the transport to bound that wait.
			if c, ok := rw.(*tls.Conn); ok {
				rw = c.NetConn()
			}
			go func(rw net.Conn) { _ = rw.Close() }(rw) // a wrapper can hide a tls.Conn
		}
	}

	if pc != nil {
		_ = pc.Close()
	}

	return ctxErr
}

var testShutdownNotify *sync.Cond

// getReadTimeout is a helper func to use system timeout if server did not intend to change it.
func (srv *Server) getReadTimeout() time.Duration {
	if srv.ReadTimeout != 0 {
		return srv.ReadTimeout
	}
	return dnsTimeout
}

func (srv *Server) getWriteTimeout() time.Duration {
	if srv.WriteTimeout != 0 {
		return srv.WriteTimeout
	}
	return dnsTimeout
}

func temporaryError(err error) bool {
	e, ok := err.(interface {
		Timeout() bool
		Temporary() bool
	})
	return ok && e.Temporary()
}

// backoff follows net/http's accept retry schedule, interruptible by Shutdown.
func (srv *Server) backoff(delay time.Duration) time.Duration {
	if delay == 0 {
		delay = 5 * time.Millisecond
	} else {
		delay = min(2*delay, time.Second)
	}
	select {
	case <-time.After(delay):
	case <-srv.shutdown:
	}
	return delay
}

// serveTCP starts a TCP listener for the server.
func (srv *Server) serveTCP(l net.Listener) error {
	defer srv.finish()
	defer func() { _ = l.Close() }()

	if srv.NotifyStartedFunc != nil {
		srv.NotifyStartedFunc()
	}

	var wg sync.WaitGroup
	defer wg.Wait()

	var tempDelay time.Duration
	for srv.isStarted() {
		rw, err := l.Accept()
		if err != nil {
			if !srv.isStarted() {
				return nil
			}
			if !temporaryError(err) && !retryableSocketError(err) {
				return err
			}
			tempDelay = srv.backoff(tempDelay)
			continue
		}
		tempDelay = 0
		srv.lock.Lock()
		if !srv.started {
			srv.lock.Unlock()
			_ = rw.Close()
			return nil
		}
		// Track the connection to allow unblocking reads on shutdown.
		srv.conns[rw] = struct{}{}
		srv.lock.Unlock()
		wg.Add(1)
		go srv.serveTCPConn(&wg, rw)
	}

	return nil
}

// serveUDP starts a UDP listener for the server.
func (srv *Server) serveUDP(l net.PacketConn) error {
	// Reader validation can fail after ActivateAndServe marks us started.
	defer srv.finish()
	defer func() { _ = l.Close() }()

	reader := Reader(defaultReader{srv})
	if srv.DecorateReader != nil {
		reader = srv.DecorateReader(reader)
	}

	lUDP, isUDP := l.(*net.UDPConn)
	readerPC, canPacketConn := reader.(PacketConnReader)
	if !isUDP && !canPacketConn {
		return &Error{err: "PacketConnReader was not implemented on Reader returned from DecorateReader but is required for net.PacketConn"}
	}

	if srv.NotifyStartedFunc != nil {
		srv.NotifyStartedFunc()
	}

	var wg sync.WaitGroup
	defer wg.Wait()

	rtimeout := srv.getReadTimeout()
	var tempDelay time.Duration
	for srv.isStarted() {
		var (
			m    []byte
			sPC  net.Addr
			sUDP *SessionUDP
			err  error
		)
		if isUDP {
			m, sUDP, err = reader.ReadUDP(lUDP, rtimeout)
		} else {
			m, sPC, err = readerPC.ReadPacketConn(l, rtimeout)
		}
		if err != nil {
			if !srv.isStarted() {
				return nil
			}
			// An idle poll or a datagram skipped by the reader is no failure.
			if temporaryError(err) {
				tempDelay = 0
				continue
			}
			if !retryableSocketError(err) {
				return err
			}
			tempDelay = srv.backoff(tempDelay)
			continue
		}
		tempDelay = 0
		if len(m) < headerSize {
			srv.MsgInvalidFunc(m, ErrShortRead)
			srv.putUDPBuffer(m)
			continue
		}
		wg.Add(1)
		go srv.serveUDPPacket(&wg, m, l, sUDP, sPC)
	}

	return nil
}

// Serve a new TCP connection.
func (srv *Server) serveTCPConn(wg *sync.WaitGroup, rw net.Conn) {
	w := &response{tsigProvider: srv.tsigProvider(), tcp: rw, server: srv, writeTimeout: srv.getWriteTimeout()}
	if srv.DecorateWriter != nil {
		w.writer = srv.DecorateWriter(w)
	} else {
		w.writer = w
	}

	reader := Reader(defaultReader{srv})
	if srv.DecorateReader != nil {
		reader = srv.DecorateReader(reader)
	}

	idleTimeout := tcpIdleTimeout
	if srv.IdleTimeout != nil {
		idleTimeout = srv.IdleTimeout()
	}

	timeout := srv.getReadTimeout()

	limit := srv.MaxTCPQueries
	if limit == 0 {
		limit = maxTCPQueries
	}

	for q := 0; (q < limit || limit == -1) && srv.isStarted(); q++ {
		if w.writeTimeout > 0 {
			// TLS also writes while reading: the handshake and key updates
			// (RFC 9846 §4.7.3). The last reply's deadline must not fail them.
			_ = rw.SetWriteDeadline(time.Now().Add(timeout).Add(w.writeTimeout))
		}
		m, err := reader.ReadTCP(w.tcp, timeout)
		if err != nil {
			// TODO(tmthrgd): handle error
			break
		}
		srv.serveDNS(m, w)
		if w.hijacked || w.closed {
			break
		}
		// The first read uses the read timeout, the rest use the
		// idle timeout.
		timeout = idleTimeout
	}

	if !w.hijacked {
		_ = w.Close()
		srv.untrackConn(rw)
	}
	wg.Done()
}

func (srv *Server) untrackConn(rw net.Conn) {
	srv.lock.Lock()
	delete(srv.conns, rw)
	srv.lock.Unlock()
}

// Serve a new UDP request.
func (srv *Server) serveUDPPacket(wg *sync.WaitGroup, m []byte, u net.PacketConn, udpSession *SessionUDP, pcSession net.Addr) {
	w := &response{tsigProvider: srv.tsigProvider(), udp: u, udpSession: udpSession, pcSession: pcSession}
	if srv.DecorateWriter != nil {
		w.writer = srv.DecorateWriter(w)
	} else {
		w.writer = w
	}

	srv.serveDNS(m, w)
	wg.Done()
}

func (srv *Server) putUDPBuffer(m []byte) {
	if cap(m) == srv.UDPSize {
		m = m[:cap(m)]
		srv.udpPool.Put(&m)
	}
}

func (srv *Server) serveDNS(m []byte, w *response) {
	req := srv.acceptRequest(m, w)
	if w.udp != nil {
		srv.putUDPBuffer(m)
	}
	if req != nil {
		srv.Handler.ServeDNS(w, req)
	}
}

// acceptRequest returns a request for the handler or handles its rejection.
func (srv *Server) acceptRequest(m []byte, w *response) *Msg {
	dh, off, err := unpackMsgHdr(m, 0)
	if err != nil {
		srv.MsgInvalidFunc(m, err)
		return nil
	}

	req := new(Msg)
	req.setHdr(dh)
	switch action := srv.MsgAcceptFunc(dh); action {
	case MsgAccept:
		// Each accepted request must reach exactly one of MsgInvalidFunc
		// and ServeDNS, including errors answered by the server.
	case MsgReject, MsgRejectNotImplemented:
		rcode := RcodeFormatError
		if action == MsgRejectNotImplemented {
			rcode = RcodeNotImplemented
		}
		srv.reject(w, req, rejectionOPT(dh, m), rcode)
		return nil
	default: // MsgIgnore
		return nil
	}

	// A datagram cut at UDPSize no longer matches its counts and fails here.
	if err = req.unpack(dh, m, off, unpackRequest); err == nil {
		err = req.checkSections(dh)
	}
	opt := req.IsEdns0()
	rcode := RcodeFormatError
	if err == nil {
		w.verifyTSIG(m, req.IsTsig())
		// RFC 8945 §5.2: a failed TSIG check comes first, and the handler
		// answers it. RFC 6891 §6.1.3: any other unknown version is BADVERS.
		if opt == nil || opt.Version() == 0 || w.tsigStatus != nil {
			return req
		}
		rcode = RcodeBadVers
		err = &Error{err: "unsupported EDNS version"}
	} else if opt == nil {
		// A later malformed record can cause unpack to discard all of Extra.
		opt = rejectionOPT(dh, m)
	}
	srv.MsgInvalidFunc(m, err)
	srv.reject(w, req, opt, rcode)
	return nil
}

func (w *response) verifyTSIG(m []byte, t *TSIG) {
	// TCP reuses the response writer across requests.
	w.tsigStatus, w.tsigRequestMAC, w.tsigTimersOnly = nil, "", false
	if t == nil {
		return
	}
	if w.tsigProvider == nil {
		w.tsigStatus = ErrSecret
		return
	}
	// Verification rewrites the ID and ARCOUNT. Keep the original wire
	// message intact for MsgInvalidFunc.
	w.tsigStatus = TsigVerifyWithProvider(bytes.Clone(m), w.tsigProvider, "", false)
	w.tsigRequestMAC = t.MAC
}

// rejectionOPT locates the OPT on an early rejection. MsgAcceptFunc rejects
// messages so that they are not decoded, so names are only skipped here.
func rejectionOPT(dh Header, m []byte) *OPT {
	if dh.Arcount == 0 {
		return nil
	}
	off, ok := headerSize, false
	for range dh.Qdcount {
		if off, ok = skipName(m, off); !ok || off+4 > len(m) {
			return nil
		}
		off += 4
	}
	beforeExtra := int(dh.Ancount) + int(dh.Nscount)
	for i := range beforeExtra + int(dh.Arcount) {
		if off, ok = skipName(m, off); !ok || off+10 > len(m) {
			return nil
		}
		rr := m[off:]
		off += 10 + int(binary.BigEndian.Uint16(rr[8:]))
		if off > len(m) {
			return nil
		}
		if i >= beforeExtra && binary.BigEndian.Uint16(rr) == TypeOPT {
			return &OPT{Hdr: RR_Header{Rrtype: TypeOPT, Ttl: binary.BigEndian.Uint32(rr[4:])}}
		}
	}
	return nil
}

// skipName returns the offset after the name at off without decoding it or
// following a compression pointer.
func skipName(m []byte, off int) (int, bool) {
	for off < len(m) {
		switch c := int(m[off]); {
		case c == 0:
			return off + 1, true
		case c >= 0xC0:
			return off + 2, true
		case c >= 0x40: // reserved label types
			return 0, false
		default:
			off += 1 + c
		}
	}
	return 0, false
}

func (srv *Server) reject(w *response, req *Msg, opt *OPT, rcode int) {
	// RFC 1035 §4.1.1 (Erratum 7587). Copy the ID and opcode into a
	// fresh header so response-only flags cannot leak from the request.
	reply := new(Msg).SetRcode(req, rcode)
	if opt != nil {
		// RFC 6891 §§6.1.1, 6.2.3, 6.2.4, 7 and RFC 6840 §5.6. Advertise
		// our size, copy DO and never echo the request's options.
		size := srv.EDNS0UDPSize
		if size == 0 {
			size = uint16(min(max(srv.UDPSize, MinMsgSize), DefaultMsgSize))
		} else if size < MinMsgSize {
			size = MinMsgSize
		}
		reply.SetEdns0(size, opt.Do())
	}
	if rcode == RcodeBadVers && w.tsigStatus == nil {
		if t := req.IsTsig(); t != nil {
			// RFC 8945 §5.3. Use the verified key and request MAC.
			reply.SetTsig(t.Hdr.Name, t.Algorithm, 300, time.Now().Unix())
		}
	}
	_ = w.WriteMsg(reply)
}

func (srv *Server) setReadDeadline(conn interface{ SetReadDeadline(time.Time) error }, timeout time.Duration) {
	srv.lock.RLock()
	defer srv.lock.RUnlock() // finish needs the lock if a nil conn panics
	// Must not override the past deadline set by ShutdownContext.
	if srv.started {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	}
}

func (srv *Server) readTCP(conn net.Conn, timeout time.Duration) ([]byte, error) {
	srv.setReadDeadline(conn, timeout)

	var length uint16
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		return nil, err
	}

	// An empty frame is not a DNS message and must not extend the idle
	// timeout (RFC 7766 §§6.2.3, 8).
	if length == 0 {
		return nil, ErrShortRead
	}

	m := make([]byte, length)
	if _, err := io.ReadFull(conn, m); err != nil {
		return nil, err
	}

	return m, nil
}

func (srv *Server) readUDP(conn *net.UDPConn, timeout time.Duration) ([]byte, *SessionUDP, error) {
	srv.setReadDeadline(conn, timeout)

	m := *srv.udpPool.Get().(*[]byte)
	n, s, err := ReadFromSessionUDP(conn, m)
	if err != nil {
		srv.putUDPBuffer(m)
		return nil, nil, err
	}
	return m[:n], s, nil
}

func (srv *Server) readPacketConn(conn net.PacketConn, timeout time.Duration) ([]byte, net.Addr, error) {
	srv.setReadDeadline(conn, timeout)

	m := *srv.udpPool.Get().(*[]byte)
	n, addr, err := conn.ReadFrom(m)
	if err != nil {
		srv.putUDPBuffer(m)
		return nil, nil, err
	}
	return m[:min(n, len(m))], addr, nil
}

// WriteMsg implements the ResponseWriter.WriteMsg method.
func (w *response) WriteMsg(m *Msg) (err error) {
	if w.closed {
		return &Error{err: "WriteMsg called after Close"}
	}

	var data []byte
	if w.tsigProvider != nil { // if no provider, dont check for the tsig (which is a longer check)
		if t := m.IsTsig(); t != nil {
			data, w.tsigRequestMAC, err = TsigGenerateWithProvider(m, w.tsigProvider, w.tsigRequestMAC, w.tsigTimersOnly)
			if err != nil {
				return err
			}
			_, err = w.writer.Write(data)
			return err
		}
	}
	data, err = m.Pack()
	if err != nil {
		return err
	}
	_, err = w.writer.Write(data)
	return err
}

// Write implements the ResponseWriter.Write method.
func (w *response) Write(m []byte) (int, error) {
	if w.closed {
		return 0, &Error{err: "Write called after Close"}
	}

	switch {
	case w.udp != nil:
		if u, ok := w.udp.(*net.UDPConn); ok {
			return WriteToSessionUDP(u, m, w.udpSession)
		}
		return w.udp.WriteTo(m, w.pcSession)
	case w.tcp != nil:
		if len(m) > MaxMsgSize {
			return 0, &Error{err: "message too large"}
		}

		msg := make([]byte, 2+len(m))
		binary.BigEndian.PutUint16(msg, uint16(len(m)))
		copy(msg[2:], m)
		if w.writeTimeout > 0 {
			// Not every net.Conn supports deadlines. Reply regardless.
			_ = w.tcp.SetWriteDeadline(time.Now().Add(w.writeTimeout))
		}
		return w.tcp.Write(msg)
	default:
		panic("dns: internal error: udp and tcp both nil")
	}
}

// LocalAddr implements the ResponseWriter.LocalAddr method.
func (w *response) LocalAddr() net.Addr {
	switch {
	case w.udp != nil:
		return w.udp.LocalAddr()
	case w.tcp != nil:
		return w.tcp.LocalAddr()
	default:
		panic("dns: internal error: udp and tcp both nil")
	}
}

// RemoteAddr implements the ResponseWriter.RemoteAddr method.
func (w *response) RemoteAddr() net.Addr {
	switch {
	case w.udpSession != nil:
		return w.udpSession.RemoteAddr()
	case w.pcSession != nil:
		return w.pcSession
	case w.tcp != nil:
		return w.tcp.RemoteAddr()
	default:
		panic("dns: internal error: udpSession, pcSession and tcp are all nil")
	}
}

// TsigStatus implements the ResponseWriter.TsigStatus method.
func (w *response) TsigStatus() error { return w.tsigStatus }

// TsigTimersOnly implements the ResponseWriter.TsigTimersOnly method.
func (w *response) TsigTimersOnly(b bool) { w.tsigTimersOnly = b }

// Hijack implements the ResponseWriter.Hijack method.
func (w *response) Hijack() {
	if w.server != nil {
		w.server.untrackConn(w.tcp)
	}
	w.hijacked = true
}

// Close implements the ResponseWriter.Close method
func (w *response) Close() error {
	if w.closed {
		return &Error{err: "connection already closed"}
	}
	w.closed = true

	switch {
	case w.udp != nil:
		// Can't close the udp conn, as that is actually the listener.
		return nil
	case w.tcp != nil:
		return w.tcp.Close()
	default:
		panic("dns: internal error: udp and tcp both nil")
	}
}

// ConnectionState() implements the ConnectionStater.ConnectionState() interface.
func (w *response) ConnectionState() *tls.ConnectionState {
	type tlsConnectionStater interface {
		ConnectionState() tls.ConnectionState
	}
	if v, ok := w.tcp.(tlsConnectionStater); ok {
		t := v.ConnectionState()
		return &t
	}
	return nil
}
