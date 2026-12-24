package dns

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrFormat indicates a malformed or misplaced TSIG record (FORMERR).
	ErrFormat error = &Error{err: "malformed TSIG"}
	// ErrTsigMACSize indicates an invalid TSIG MAC length or encoding (FORMERR).
	ErrTsigMACSize error = &Error{err: "invalid TSIG MAC size"}
	// ErrTsigTrunc indicates an authenticated MAC rejected by truncation policy (BADTRUNC).
	ErrTsigTrunc error = &Error{err: "truncated TSIG MAC"}
)

// HMAC hashing codes. These are transmitted as domain names.
const (
	HmacSHA1   = "hmac-sha1."
	HmacSHA224 = "hmac-sha224."
	HmacSHA256 = "hmac-sha256."
	HmacSHA384 = "hmac-sha384."
	HmacSHA512 = "hmac-sha512."

	HmacMD5 = "hmac-md5.sig-alg.reg.int." // Deprecated: HmacMD5 is no longer supported.
)

// TsigProvider provides the API to plug-in a custom TSIG implementation.
type TsigProvider interface {
	// Generate is passed the DNS message to be signed and the partial TSIG RR. It returns the signature and nil, otherwise an error.
	Generate(msg []byte, t *TSIG) ([]byte, error)
	// Verify checks the MAC using the provider's algorithm and truncation policy.
	// Return ErrTsigTrunc only if the received prefix was authenticated.
	Verify(msg []byte, t *TSIG) error
}

type tsigHMACProvider string

func (key tsigHMACProvider) Generate(msg []byte, t *TSIG) ([]byte, error) {
	rawsecret, err := fromBase64([]byte(key))
	if len(rawsecret) == 0 {
		return nil, ErrSecret
	}
	if err != nil {
		return nil, err
	}
	var h hash.Hash
	switch CanonicalName(t.Algorithm) {
	case HmacSHA1:
		h = hmac.New(sha1.New, rawsecret)
	case HmacSHA224:
		h = hmac.New(sha256.New224, rawsecret)
	case HmacSHA256:
		h = hmac.New(sha256.New, rawsecret)
	case HmacSHA384:
		h = hmac.New(sha512.New384, rawsecret)
	case HmacSHA512:
		h = hmac.New(sha512.New, rawsecret)
	default:
		return nil, ErrKeyAlg
	}
	h.Write(msg)
	return h.Sum(nil), nil
}

func (key tsigHMACProvider) Verify(msg []byte, t *TSIG) error {
	b, err := key.Generate(msg, t)
	if err != nil {
		return err
	}
	// RFC 8945 §5.2.2.1 requires FORMERR below "the larger of 10 (octets)
	// and half the length of the hash function in use" or above the full MAC.
	size := int(t.MACSize)
	if size < max(10, len(b)/2) || size > len(b) || len(t.MAC) != 2*size {
		return ErrTsigMACSize
	}
	mac, err := hex.DecodeString(t.MAC)
	if err != nil {
		return ErrTsigMACSize
	}
	if !hmac.Equal(b[:size], mac) {
		return ErrSig
	}
	// RFC 8945 §§5.2.4, 7. The built-in provider requires a full MAC.
	if size < len(b) {
		return ErrTsigTrunc
	}
	return nil
}

type tsigSecretProvider map[string]string

func (ts tsigSecretProvider) lookup(name string) (string, bool) {
	// RFC 4343 §3. Also support existing maps keyed by the original spelling.
	key, ok := ts[CanonicalName(name)]
	if !ok {
		key, ok = ts[name]
	}
	return key, ok
}

func (ts tsigSecretProvider) Generate(msg []byte, t *TSIG) ([]byte, error) {
	key, ok := ts.lookup(t.Hdr.Name)
	if !ok {
		return nil, ErrSecret
	}
	return tsigHMACProvider(key).Generate(msg, t)
}

func (ts tsigSecretProvider) Verify(msg []byte, t *TSIG) error {
	key, ok := ts.lookup(t.Hdr.Name)
	if !ok {
		return ErrSecret
	}
	return tsigHMACProvider(key).Verify(msg, t)
}

// TSIG is the RR that holds the transaction signature of a message.
// See RFC 8945 §4.2.
type TSIG struct {
	Hdr        RR_Header
	Algorithm  string `dns:"domain-name"`
	TimeSigned uint64 `dns:"uint48"`
	Fudge      uint16
	MACSize    uint16
	MAC        string `dns:"size-hex:MACSize"`
	OrigId     uint16
	Error      uint16
	OtherLen   uint16
	OtherData  string `dns:"size-hex:OtherLen"`
}

// TSIG has no official presentation format, but this will suffice.

func (rr *TSIG) String() string {
	s := "\n;; TSIG PSEUDOSECTION:\n; " // add another semi-colon to signify TSIG does not have a presentation format
	s += rr.Hdr.String() +
		" " + rr.Algorithm +
		" " + tsigTimeToString(rr.TimeSigned) +
		" " + strconv.Itoa(int(rr.Fudge)) +
		" " + strconv.Itoa(int(rr.MACSize)) +
		" " + strings.ToUpper(rr.MAC) +
		" " + strconv.Itoa(int(rr.OrigId)) +
		" " + strconv.Itoa(int(rr.Error)) + // BIND prints NOERROR
		" " + strconv.Itoa(int(rr.OtherLen)) +
		" " + rr.OtherData
	return s
}

func (*TSIG) parse(c *zlexer, origin string) *ParseError {
	return &ParseError{err: "TSIG records do not have a presentation format"}
}

// The following values must be put in wireformat, so that the MAC can be calculated.
// RFC 8945 §4.3.3. TSIG Variables.
type tsigWireFmt struct {
	// From RR_Header
	Name  string `dns:"domain-name"`
	Class uint16
	Ttl   uint32
	// Rdata of the TSIG
	Algorithm  string `dns:"domain-name"`
	TimeSigned uint64 `dns:"uint48"`
	Fudge      uint16
	// MACSize, MAC and OrigId excluded
	Error     uint16
	OtherLen  uint16
	OtherData string `dns:"size-hex:OtherLen"`
}

// RFC 8945 §4.3.1. Request MAC.
type macWireFmt struct {
	MACSize uint16
	MAC     string `dns:"size-hex:MACSize"`
}

// RFC 8945 §4.3.3.1. Time values used in TSIG calculations.
type timerWireFmt struct {
	TimeSigned uint64 `dns:"uint48"`
	Fudge      uint16
}

// TsigGenerate signs the message and removes its trailing TSIG stub.
// It returns ErrNoSig if the last Additional record is not a TSIG.
// A zero TimeSigned or Fudge defaults to the current time or 300 seconds,
// respectively. For the first message, use an empty requestMAC and false
// for timersOnly.
func TsigGenerate(m *Msg, secret, requestMAC string, timersOnly bool) ([]byte, string, error) {
	return TsigGenerateWithProvider(m, tsigHMACProvider(secret), requestMAC, timersOnly)
}

// TsigGenerateWithProvider is similar to TsigGenerate, but allows for a custom TsigProvider.
func TsigGenerateWithProvider(m *Msg, provider TsigProvider, requestMAC string, timersOnly bool) ([]byte, string, error) {
	if m == nil || len(m.Extra) == 0 {
		return nil, "", ErrNoSig
	}
	rr, ok := m.Extra[len(m.Extra)-1].(*TSIG)
	if !ok || rr == nil || rr.Hdr.Rrtype != TypeTSIG {
		return nil, "", ErrNoSig
	}
	m.Extra = m.Extra[0 : len(m.Extra)-1] // kill the TSIG from the msg
	mbuf, err := m.Pack()
	if err != nil {
		return nil, "", err
	}

	if rr.Error != RcodeBadTime {
		if rr.TimeSigned == 0 {
			rr.TimeSigned = uint64(time.Now().Unix())
		}
		if rr.Fudge == 0 {
			rr.Fudge = 300
		}
	}
	buf, err := tsigBuffer(mbuf, rr, requestMAC, timersOnly)
	if err != nil {
		return nil, "", err
	}

	t := new(TSIG)
	// Copy all TSIG fields except MAC, its size, and time signed which are filled when signing.
	*t = *rr
	t.TimeSigned = 0
	t.MAC = ""
	t.MACSize = 0

	// Sign unless there is a key or MAC validation error (RFC 8945 5.3.2)
	if rr.Error != RcodeBadKey && rr.Error != RcodeBadSig {
		if provider == nil {
			return nil, "", ErrSecret
		}
		mac, err := provider.Generate(buf, rr)
		if err != nil {
			return nil, "", err
		}
		t.TimeSigned = rr.TimeSigned
		t.MAC = hex.EncodeToString(mac)
		t.MACSize = uint16(len(t.MAC) / 2) // Size is half!
	}

	tbuf := make([]byte, Len(t))
	off, err := PackRR(t, tbuf, 0, nil, false)
	if err != nil {
		return nil, "", err
	}
	mbuf = append(mbuf, tbuf[:off]...)
	// Update the ArCount directly in the buffer.
	binary.BigEndian.PutUint16(mbuf[10:], uint16(len(m.Extra)+1))

	return mbuf, t.MAC, nil
}

// TsigVerify verifies the TSIG without modifying msg. It requires a full
// HMAC and returns ErrTsigTrunc for an otherwise valid truncated MAC.
func TsigVerify(msg []byte, secret, requestMAC string, timersOnly bool) error {
	return tsigVerify(msg, tsigHMACProvider(secret), requestMAC, timersOnly, uint64(time.Now().Unix()))
}

// TsigVerifyWithProvider is similar to TsigVerify, but allows for a custom TsigProvider.
func TsigVerifyWithProvider(msg []byte, provider TsigProvider, requestMAC string, timersOnly bool) error {
	return tsigVerify(msg, provider, requestMAC, timersOnly, uint64(time.Now().Unix()))
}

// actual implementation of TsigVerify, taking the current time ('now') as a parameter for the convenience of tests.
func tsigVerify(msg []byte, provider TsigProvider, requestMAC string, timersOnly bool, now uint64) error {
	return tsigVerifyWithPrefix(nil, msg, provider, requestMAC, timersOnly, now)
}

// tsigVerifyWithPrefix verifies a TSIG over Prior MAC || unsignedPrefix || stripped(msg) || TSIG vars/timers
// per RFC 8945 §5.3.1 for multi-message TCP responses containing unsigned intermediate messages.
func tsigVerifyWithPrefix(unsignedPrefix, msg []byte, provider TsigProvider, requestMAC string, timersOnly bool, now uint64) error {
	// Strip the TSIG from the incoming msg
	stripped, tsig, err := stripTsig(msg)
	if err == errTsigPosition {
		return ErrFormat
	}
	if err != nil {
		return err
	}
	// RFC 8945 §§5.3.2, 5.4. An unsigned TSIG error cannot be authenticated. Key
	// and MAC errors are always unsigned, and BIND never signs BADTRUNC.
	if tsig.Error == RcodeBadKey || tsig.Error == RcodeBadSig ||
		tsig.MACSize == 0 && msg[3]&0xf == RcodeNotAuth {
		return ErrAuth
	}
	if provider == nil {
		return ErrSecret
	}

	buf, err := tsigBufferWithPrefix(unsignedPrefix, stripped, tsig, requestMAC, timersOnly)
	if err != nil {
		return err
	}

	// RFC 8945 §5.2 checks request time after authentication but before
	// local truncation policy.
	err = provider.Verify(buf, tsig)
	if err != nil && err != ErrTsigTrunc {
		return err
	}
	// RFC 8945 §5.2 checks the key first, so an empty MAC is rejected only
	// here. No provider may accept one.
	if tsig.MACSize == 0 {
		return ErrTsigMACSize
	}
	// RFC 8945 §5.3.1. A timers-only MAC does not cover Error or Other Data.
	if timersOnly && tsig.Error != 0 {
		return ErrAuth
	}

	// Fudge factor works both ways. A message can arrive before it was signed because
	// of clock skew.
	// RFC 8945 §§5.2.2–5.2.3 require checking the MAC before the time.
	ti := now - tsig.TimeSigned
	if now < tsig.TimeSigned {
		ti = tsig.TimeSigned - now
	}
	if uint64(tsig.Fudge) < ti {
		return ErrTime
	}
	if err != nil {
		return err
	}

	// RFC 8945 §§5.2.3, 5.4.3–5.4.4. BADTIME echoes the client's time.
	// The server's 48-bit time is authenticated data, never a clock source.
	switch tsig.Error {
	case RcodeBadTime:
		if tsig.OtherLen != 6 || len(tsig.OtherData) != 12 {
			return ErrFormat
		}
		return ErrTime
	case RcodeBadTrunc:
		return ErrTsigTrunc
	}
	if tsig.Error != 0 || msg[3]&0xf == RcodeNotAuth {
		return ErrAuth
	}
	return nil
}

// Create a wiredata buffer for the MAC calculation.
func tsigBuffer(msgbuf []byte, rr *TSIG, requestMAC string, timersOnly bool) ([]byte, error) {
	return tsigBufferWithPrefix(nil, msgbuf, rr, requestMAC, timersOnly)
}

func tsigBufferWithPrefix(unsignedPrefix, msgbuf []byte, rr *TSIG, requestMAC string, timersOnly bool) ([]byte, error) {
	var buf []byte

	if requestMAC != "" {
		m := new(macWireFmt)
		m.MACSize = uint16(len(requestMAC) / 2)
		m.MAC = requestMAC
		buf = make([]byte, len(requestMAC)) // long enough
		n, err := packMacWire(m, buf)
		if err != nil {
			return nil, err
		}
		buf = buf[:n]
	}

	tsigvar := make([]byte, DefaultMsgSize)
	if timersOnly {
		tsig := new(timerWireFmt)
		tsig.TimeSigned = rr.TimeSigned
		tsig.Fudge = rr.Fudge
		n, err := packTimerWire(tsig, tsigvar)
		if err != nil {
			return nil, err
		}
		tsigvar = tsigvar[:n]
	} else {
		tsig := new(tsigWireFmt)
		tsig.Name = CanonicalName(rr.Hdr.Name)
		tsig.Class = ClassANY
		tsig.Ttl = rr.Hdr.Ttl
		tsig.Algorithm = CanonicalName(rr.Algorithm)
		tsig.TimeSigned = rr.TimeSigned
		tsig.Fudge = rr.Fudge
		tsig.Error = rr.Error
		tsig.OtherLen = rr.OtherLen
		tsig.OtherData = rr.OtherData
		n, err := packTsigWire(tsig, tsigvar)
		if err != nil {
			return nil, err
		}
		tsigvar = tsigvar[:n]
	}

	buf = slices.Grow(buf, len(unsignedPrefix)+len(msgbuf)+len(tsigvar))
	buf = append(buf, unsignedPrefix...)
	// RFC 8945 §4.3.2. Substitute the original ID only in the MAC input.
	buf = binary.BigEndian.AppendUint16(buf, rr.OrigId)
	buf = append(buf, msgbuf[2:]...)
	return append(buf, tsigvar...), nil
}

var errTsigPosition = &Error{err: "TSIG must be unique and last in Additional"}

// Strip the TSIG from the raw message.
func stripTsig(msg []byte) ([]byte, *TSIG, error) {
	dh, off, err := unpackMsgHdr(msg, 0)
	if err != nil {
		return nil, nil, err
	}

	for range dh.Qdcount {
		_, off, err = unpackQuestion(msg, off, true)
		if err != nil {
			return nil, nil, err
		}
	}

	// RFC 8945 §5.2 (Erratum 7983). Check all three sections before
	// modifying ARCOUNT so the verified key is the one returned by IsTsig.
	var tsig *TSIG
	count := int(dh.Ancount) + int(dh.Nscount) + int(dh.Arcount)
	for i := range count {
		if off == len(msg) {
			return nil, nil, ErrShortRead
		}
		h, start, bounded, err := unpackHeader(msg, off)
		if err != nil {
			return nil, nil, err
		}
		if h.Rrtype == TypeTSIG {
			if dh.Arcount == 0 || i != count-1 {
				return nil, nil, errTsigPosition
			}
			if err := checkTsigLengths(bounded[start:]); err != nil {
				return nil, nil, err
			}
		}
		rr, next, err := UnpackRRWithHeader(h, bounded, start)
		if err != nil {
			return nil, nil, err
		}
		if t, ok := rr.(*TSIG); ok {
			tsig = t
			break
		}
		off = next
	}
	if tsig == nil {
		return nil, nil, ErrNoSig
	}
	stripped := bytes.Clone(msg[:off])
	binary.BigEndian.PutUint16(stripped[10:], dh.Arcount-1)
	return stripped, tsig, nil
}

// RFC 8945 §4.2. Check the MAC boundary before the general RR decoder
// can interpret misplaced MAC octets as Original ID, Error or Other Len.
func checkTsigLengths(rdata []byte) error {
	off, ok := skipName(rdata, 0)
	if !ok || len(rdata)-off < 10 {
		return ErrFormat
	}
	// Time Signed (6), Fudge (2), MAC Size (2), MAC, then three uint16s.
	macSize := int(binary.BigEndian.Uint16(rdata[off+8:]))
	other := off + 10 + macSize + 6
	if other > len(rdata) || int(binary.BigEndian.Uint16(rdata[other-2:])) != len(rdata)-other {
		return ErrTsigMACSize
	}
	return nil
}

// Translate the TSIG time signed into a date. There is no
// need for RFC1982 calculations as this date is 48 bits.
func tsigTimeToString(t uint64) string {
	ti := time.Unix(int64(t), 0).UTC()
	return ti.Format("20060102150405")
}

func packTsigWire(tw *tsigWireFmt, msg []byte) (int, error) {
	// copied from zmsg.go TSIG packing
	// RR_Header
	off, err := PackDomainName(tw.Name, msg, 0, nil, false)
	if err != nil {
		return off, err
	}
	off, err = packUint16(tw.Class, msg, off)
	if err != nil {
		return off, err
	}
	off, err = packUint32(tw.Ttl, msg, off)
	if err != nil {
		return off, err
	}

	off, err = PackDomainName(tw.Algorithm, msg, off, nil, false)
	if err != nil {
		return off, err
	}
	off, err = packUint48(tw.TimeSigned, msg, off)
	if err != nil {
		return off, err
	}
	off, err = packUint16(tw.Fudge, msg, off)
	if err != nil {
		return off, err
	}

	off, err = packUint16(tw.Error, msg, off)
	if err != nil {
		return off, err
	}
	off, err = packUint16(tw.OtherLen, msg, off)
	if err != nil {
		return off, err
	}
	off, err = packStringHex(tw.OtherData, msg, off)
	if err != nil {
		return off, err
	}
	return off, nil
}

func packMacWire(mw *macWireFmt, msg []byte) (int, error) {
	off, err := packUint16(mw.MACSize, msg, 0)
	if err != nil {
		return off, err
	}
	off, err = packStringHex(mw.MAC, msg, off)
	if err != nil {
		return off, err
	}
	return off, nil
}

func packTimerWire(tw *timerWireFmt, msg []byte) (int, error) {
	off, err := packUint48(tw.TimeSigned, msg, 0)
	if err != nil {
		return off, err
	}
	off, err = packUint16(tw.Fudge, msg, off)
	if err != nil {
		return off, err
	}
	return off, nil
}
