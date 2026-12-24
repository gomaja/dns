package dns

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"math/big"
	"time"
)

// Sign signs a dns.Msg. It fills the signature with the appropriate data.
// The SIG record should have the SignerName, KeyTag, Algorithm, Inception
// and Expiration set.
func (rr *SIG) Sign(k crypto.Signer, m *Msg) ([]byte, error) {
	if k == nil {
		return nil, ErrPrivKey
	}
	if rr.KeyTag == 0 || rr.SignerName == "" || rr.Algorithm == 0 {
		return nil, ErrKey
	}

	rr.Hdr = RR_Header{Name: ".", Rrtype: TypeSIG, Class: ClassANY, Ttl: 0}
	rr.OrigTtl, rr.TypeCovered, rr.Labels = 0, 0, 0
	rr.Signature = ""

	// PackBuffer needs space for the uncompressed message even when
	// the signed wire message uses compression.
	buf := make([]byte, msgLenWithCompressionMap(m, nil)+Len(rr))
	mbuf, err := m.PackBuffer(buf)
	if err != nil {
		return nil, err
	}
	if &buf[0] != &mbuf[0] {
		return nil, ErrBuf
	}
	off, err := PackRR(rr, buf, len(mbuf), nil, false)
	if err != nil {
		return nil, err
	}
	buf = buf[:off:cap(buf)]

	h, cryptohash, err := hashFromAlgorithm(rr.Algorithm)
	if err != nil {
		return nil, err
	}

	// Write SIG rdata
	h.Write(buf[len(mbuf)+1+2+2+4+2:])
	// Write message
	h.Write(buf[:len(mbuf)])

	signature, err := sign(k, h.Sum(nil), cryptohash, rr.Algorithm)
	if err != nil {
		return nil, err
	}

	rr.Signature = toBase64(signature)

	buf = append(buf, signature...)
	if len(buf) > int(^uint16(0)) {
		return nil, ErrBuf
	}
	// Adjust sig data length
	rdoff := len(mbuf) + 1 + 2 + 2 + 4
	rdlen := binary.BigEndian.Uint16(buf[rdoff:])
	rdlen += uint16(len(signature))
	binary.BigEndian.PutUint16(buf[rdoff:], rdlen)
	// RFC 2931 §3.1. Count the SIG only after signing the original header.
	adc := binary.BigEndian.Uint16(buf[10:])
	adc++
	binary.BigEndian.PutUint16(buf[10:], adc)
	return buf, nil
}

// Verify validates the message buf using the key k.
// It's assumed that buf is a valid message from which rr was unpacked.
func (rr *SIG) Verify(k *KEY, buf []byte) error {
	if k == nil {
		return ErrKey
	}
	if rr.KeyTag == 0 || rr.SignerName == "" || rr.Algorithm == 0 {
		return ErrKey
	}

	h, cryptohash, err := hashFromAlgorithm(rr.Algorithm)
	if err != nil {
		return err
	}

	// RFC 2931 §3.1. The final Additional record must be the SIG(0).
	dh, offset, err := unpackMsgHdr(buf, 0)
	if err != nil {
		return err
	}
	if dh.Arcount == 0 {
		return ErrNoSig
	}
	for range dh.Qdcount {
		_, offset, err = unpackQuestion(buf, offset, true)
		if err != nil {
			return err
		}
	}
	count := int(dh.Ancount) + int(dh.Nscount) + int(dh.Arcount)
	for range count - 1 {
		if offset == len(buf) {
			return ErrShortRead
		}
		_, _, record, err := unpackHeader(buf, offset)
		if err != nil {
			return err
		}
		offset = len(record)
	}

	bodyend := offset
	hdr, sigstart, record, err := unpackHeader(buf, offset)
	if err != nil {
		return err
	}
	if hdr.Rrtype != TypeSIG {
		return ErrNoSig
	}
	// The fixed SIG fields take 18 octets, followed by the signer name.
	if len(record) != len(buf) || hdr.Rdlength < 19 {
		return ErrRdata
	}
	if binary.BigEndian.Uint16(buf[sigstart:]) != 0 {
		return ErrNoSig
	}
	expire := binary.BigEndian.Uint32(buf[sigstart+8:])
	incept := binary.BigEndian.Uint32(buf[sigstart+12:])
	now := uint32(time.Now().Unix())
	if now < incept || now > expire {
		return ErrTime
	}
	signername, sigend, err := UnpackDomainName(buf, sigstart+18)
	if err != nil {
		return err
	}
	// If key has come from the DNS name compression might
	// have mangled the case of the name
	if !equal(signername, k.Header().Name) {
		return &Error{err: "signer name doesn't match key name"}
	}
	// Hash the original 16-bit ARCOUNT without modifying the caller's buffer.
	var arcount [2]byte
	binary.BigEndian.PutUint16(arcount[:], dh.Arcount-1)
	h.Write(buf[sigstart:sigend])
	h.Write(buf[:10])
	h.Write(arcount[:])
	h.Write(buf[headerSize:bodyend])

	hashed := h.Sum(nil)
	sig := buf[sigend:]
	switch k.Algorithm {
	case RSASHA1, RSASHA256, RSASHA512:
		pk := k.publicKeyRSA()
		if pk != nil {
			return rsa.VerifyPKCS1v15(pk, cryptohash, hashed, sig)
		}
	case ECDSAP256SHA256, ECDSAP384SHA384:
		pk := k.publicKeyECDSA()
		r := new(big.Int).SetBytes(sig[:len(sig)/2])
		s := new(big.Int).SetBytes(sig[len(sig)/2:])
		if pk != nil {
			if ecdsa.Verify(pk, hashed, r, s) {
				return nil
			}
			return ErrSig
		}
	case ED25519:
		pk := k.publicKeyED25519()
		if pk != nil {
			if ed25519.Verify(pk, hashed, sig) {
				return nil
			}
			return ErrSig
		}
	}
	return ErrKeyAlg
}
