package dns

import (
	"crypto/sha1"
	"strings"
)

// HashName returns the uppercase NSEC3 hash of label or an empty string on
// error. It accepts the full iteration range. Use [HashNameLimit] to bound
// the work for untrusted iteration counts.
func HashName(label string, ha uint8, iter uint16, salt string) string {
	hash, _ := HashNameLimit(label, ha, iter, salt, ^uint16(0))
	return hash
}

// HashNameLimit hashes a fully qualified name as specified in RFC 5155 §5.
// Salt is hexadecimal, or empty for no salt. It returns an error before
// hashing if iter exceeds maxIter. A limit of zero permits only the initial
// hash, as required for zone publishers by RFC 9276 §3.1. Validators
// can set their own limit following RFC 9276 §3.2.
func HashNameLimit(label string, ha uint8, iter uint16, salt string, maxIter uint16) (string, error) {
	if ha != SHA1 {
		return "", ErrAlg
	}
	if iter > maxIter {
		return "", &Error{err: "NSEC3 iteration limit exceeded"}
	}
	if label == "" || len(label) > maxDomainNamePresentationLength {
		return "", ErrRdata
	}
	wireSalt, err := decodeHexField(salt)
	if err != nil {
		return "", err
	}
	var name [maxDomainNameWireOctets]byte
	off, err := PackDomainName(label, name[:], 0, nil, false)
	if err != nil {
		return "", err
	}
	lowerWireName(name[:off])

	s := sha1.New()
	s.Write(name[:off])
	s.Write(wireSalt)
	nsec3 := s.Sum(nil)

	for range iter {
		s.Reset()
		s.Write(nsec3)
		s.Write(wireSalt)
		nsec3 = s.Sum(nsec3[:0])
	}
	return toBase32(nsec3), nil
}

// RFC 5155 §§1.3, 3.3 (Erratum 3544). The unpadded base32hex digits
// sort in hash order when compared in the same case.
func nsec3HashLabel(s string) string {
	if len(s) != base32HexNoPadEncoding.EncodedLen(sha1.Size) {
		return ""
	}
	for i := range len(s) {
		c := s[i]
		if c >= '0' && c <= '9' || c >= 'A' && c <= 'V' || c >= 'a' && c <= 'v' {
			continue
		}
		return ""
	}
	return strings.ToUpper(s)
}

func (rr *NSEC3) hashes(name string) (owner, hash string) {
	if len(name) > maxDomainNamePresentationLength || len(rr.Hdr.Name) > maxDomainNamePresentationLength {
		return "", ""
	}
	if _, ok := IsDomainName(rr.Hdr.Name); !ok {
		return "", ""
	}
	label, zone, ok := strings.Cut(rr.Hdr.Name, ".")
	if !ok {
		return "", ""
	}
	owner = nsec3HashLabel(label)
	if owner == "" || !IsSubDomain(Fqdn(zone), name) {
		return "", ""
	}
	return owner, HashName(name, rr.Hash, rr.Iterations, rr.Salt)
}

// Cover returns true if a name is covered by the NSEC3 record.
func (rr *NSEC3) Cover(name string) bool {
	next := nsec3HashLabel(rr.NextDomain)
	if next == "" {
		return false
	}
	owner, hash := rr.hashes(name)
	if hash == "" {
		return false
	}
	// RFC 5155 §1.3. Neither endpoint is covered. When the interval
	// wraps, equal endpoints cover every hash except the owner itself.
	if owner < next {
		return owner < hash && hash < next
	}
	return owner < hash || hash < next
}

// Match returns true if a name matches the NSEC3 record.
func (rr *NSEC3) Match(name string) bool {
	owner, hash := rr.hashes(name)
	return hash != "" && hash == owner
}
