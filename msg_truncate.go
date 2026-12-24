package dns

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"strings"
)

// Truncate fits a reply to size bytes, first trying without compression, then
// enabling compression and, if necessary, removing whole RRsets. It sets
// Compress to false if the uncompressed message fits.
//
// Truncate sets TC if it omits Answer or Authority data or required
// in-domain referral glue. Omitting optional Additional data does not set
// TC. A previously set TC bit is retained.
//
// Truncate preserves the question, OPT and trailing TSIG, even if those
// alone exceed size. Call Truncate before signing with TsigGenerate; for
// custom TSIG providers with non-standard algorithms, set MACSize on the
// TSIG stub so its wire length is reserved. For unsigned messages, sizes
// below MinMsgSize are treated as MinMsgSize; for signed messages, size is
// respected as given (callers should apply the RFC 6891 §6.2.3 MinMsgSize
// floor themselves when needed). For UDP, use the request's advertised EDNS
// size or MinMsgSize without EDNS. For TCP, use MaxMsgSize.
func (dns *Msg) Truncate(size int) {
	tsig := dns.IsTsig()
	var reserve int
	if tsig != nil {
		dns.Extra = dns.Extra[:len(dns.Extra)-1]
		reserve = tsigWireLen(tsig)
		size = max(size, 0) - reserve
	} else {
		// Preserve the EDNS payload size floor for unsigned replies (RFC 6891 §6.2.3).
		size = max(size, MinMsgSize)
	}

	dns.Compress = msgLenWithCompressionMap(dns, nil) > size
	if !dns.Compress && tsig == nil {
		return
	}

	// RFC 6891 §7 and RFC 8945 §5.3. Neither OPT nor the separately
	// packed TSIG can benefit from name compression.
	opt := dns.popEdns0()
	if opt != nil {
		size -= Len(opt)
	}

	if dns.Compress {
		dns.truncateRRsets(size, reserve)
	}

	if opt != nil {
		dns.Extra = append(dns.Extra, opt)
	}
	if tsig != nil {
		dns.Extra = append(dns.Extra, tsig)
	}
}

// TsigGenerate replaces any existing MAC and appends the RR uncompressed
// (RFC 8945 §§4.2, 5.3.2, 6). Keep the sizes in sync with tsigHMACProvider.
func tsigWireLen(t *TSIG) int {
	n := Len(t) - len(t.MAC)/2
	if t.Error == RcodeBadKey || t.Error == RcodeBadSig {
		return n
	}
	switch CanonicalName(t.Algorithm) {
	case HmacSHA1:
		return n + sha1.Size
	case HmacSHA224:
		return n + sha256.Size224
	case HmacSHA256:
		return n + sha256.Size
	case HmacSHA384:
		return n + sha512.Size384
	case HmacSHA512:
		return n + sha512.Size
	default:
		// A custom provider may supply its expected MAC size on the stub.
		return n + max(int(t.MACSize), len(t.MAC)/2)
	}
}

// Truncate at a whole RRset boundary and set TC for missing required
// data (RFC 2181 §9). size excludes OPT and the TSIG reservation.
func (dns *Msg) truncateRRsets(size, reserve int) {
	// Len can overestimate encoded RDATA, for example a padded RRSIG.
	// Use the packer's actual offsets. Leave room for packDomainName to
	// check a label before replacing it with a compression pointer.
	limit := size + reserve
	buf := make([]byte, min(max(limit, 0), MaxMsgSize)+maxDomainNameWireOctets)
	compression := compressionMap{int: make(map[string]uint16)}
	off := headerSize
	var err error
	for _, q := range dns.Question {
		off, err = q.pack(buf, off, compression, true)
		if err != nil {
			break
		}
	}
	if err != nil || off > limit {
		dns.Truncated = true
		dns.Answer, dns.Ns, dns.Extra = nil, nil, nil
		return
	}

	// Remember where the signed reply overflows. For TSIG, continue
	// just far enough to tell whether the unsigned reply would fit.
	sections := [...]*[]RR{&dns.Answer, &dns.Ns, &dns.Extra}
	answer, authority := dns.rrSections()
	kinds := [...]rrSection{answer, authority, ordinaryRR}
	cut, fit := -1, 0
	if off > size {
		// The question fits only without TSIG. No ordinary RR can fit.
		cut = 0
	}
scan:
	for i, section := range sections {
		for n, rr := range *section {
			if rr == nil {
				continue
			}
			_, off, err = packRR(kinds[i].forPack(rr), buf, off, compression, true)
			if cut == -1 && (err != nil || off > size) {
				cut, fit = i, n
			}
			if err != nil || off > limit {
				break scan
			}
		}
	}
	if cut == -1 {
		return
	}

	// Regroup only the overflowing section, preserving preceding sections.
	section := sections[cut]
	saved := [...][]RR{dns.Answer, dns.Ns, dns.Extra}
	for _, rest := range sections[cut:] {
		*rest = (*rest)[:0]
	}
	var tc bool
	*section, tc = dns.truncateSets(saved[cut], fit, section == &dns.Extra, kinds[cut], buf, size)
	if !tc {
		if section != &dns.Extra {
			// Regrouping alone made this section fit. Go on with the rest.
			for i := cut + 1; i < len(sections); i++ {
				*sections[i] = saved[i]
			}
			dns.truncateRRsets(size, reserve)
		}
		return
	}
	dns.Truncated = true
	if reserve > 0 {
		// A truncated signed reply holds only the question, OPT and
		// TSIG, with RCODE 0 (RFC 8945 §5.3, RFC 6891 §7).
		dns.Answer, dns.Ns, dns.Extra = nil, nil, nil
		dns.Rcode = RcodeSuccess
	}
}

type rrsetKey struct {
	name          string
	rrtype, class uint16
}

// Normalize equivalent label escapes before folding ASCII case (RFC 4343
// §§2.1, 3 and Errata 2647).
func truncateName(name string) string {
	if strings.Contains(name, "\\") {
		var buf [maxDomainNameWireOctets]byte
		if n, err := PackDomainName(name, buf[:], 0, nil, false); err == nil {
			if s, _, err := UnpackDomainName(buf[:n], 0); err == nil {
				name = s
			}
		}
	}
	return CanonicalName(name)
}

// RFC 9471 §§3.1–3.2 require in-domain address records in referrals.
// Sibling glue is optional. A referral can follow an alias, but must then be
// for the alias target, not for the zone that holds the alias (RFC 9499 §4).
func (dns *Msg) referralGlue() map[rrsetKey]bool {
	if !dns.Response || dns.Opcode != OpcodeQuery || dns.Rcode != RcodeSuccess ||
		len(dns.Question) != 1 || (len(dns.Answer) == 0 && dns.Authoritative) {
		return nil
	}
	name := truncateName(dns.Question[0].Name)
	if len(dns.Answer) > 0 {
		targets := make(map[string]string)
		for _, rr := range dns.Answer {
			switch r := rr.(type) {
			case *CNAME:
				targets[truncateName(r.Hdr.Name)] = truncateName(r.Target)
			case nil, *DNAME, *RRSIG:
			default:
				return nil
			}
		}
		if qtype := dns.Question[0].Qtype; len(targets) == 0 || qtype == TypeCNAME || qtype == TypeANY {
			return nil // The answer is complete.
		}
		for range targets {
			if target, ok := targets[name]; ok {
				name = target
			}
		}
	}
	glue := make(map[rrsetKey]bool)
	for _, rr := range dns.Ns {
		switch r := rr.(type) {
		case *SOA:
			return nil
		case *NS:
			zone, target := truncateName(r.Hdr.Name), truncateName(r.Ns)
			if IsSubDomain(zone, name) && IsSubDomain(zone, target) {
				glue[rrsetKey{target, TypeA, r.Hdr.Class}] = true
				glue[rrsetKey{target, TypeAAAA, r.Hdr.Class}] = true
			}
		}
	}
	return glue
}

// Group even non-adjacent records by first appearance (RFC 2181 §5).
// Keep signatures with the RRset they cover (RFC 4035 §§2.2, 3.1.1).
func (dns Msg) truncateSets(rrs []RR, fit int, additional bool, kind rrSection, buf []byte, size int) ([]RR, bool) {
	var glue map[rrsetKey]bool
	if additional {
		glue = dns.referralGlue()
	}
	if fit == 0 && len(glue) == 0 {
		return nil, !additional
	}

	regroup := len(glue) > 0
	sets := make(map[rrsetKey][]RR)
	var required, other []rrsetKey
	for i, rr := range rrs {
		if rr == nil {
			continue
		}
		h := rr.Header()
		key := rrsetKey{truncateName(h.Name), h.Rrtype, h.Class}
		if sig, ok := rr.(*RRSIG); ok {
			key.rrtype = sig.TypeCovered
		}
		if set := sets[key]; set != nil {
			// A single oversized RRset at the front leaves nothing to
			// retain, unless glue elsewhere has priority.
			if i == fit && len(set) == fit && len(glue) == 0 {
				return nil, !additional
			}
			regroup = regroup || i >= fit
			sets[key] = append(set, rr)
			continue
		}
		// Beyond the first overflow only members of earlier RRsets
		// and required glue can affect the result.
		if i >= fit && !glue[key] {
			continue
		}
		sets[key] = rrs[i : i+1 : i+1]
		if !additional || glue[key] {
			required = append(required, key)
		} else {
			other = append(other, key)
		}
	}

	if !regroup {
		return rrs[:fit], !additional
	}

	// Rebuild the compression map from the retained prefix. This copy
	// has no OPT to carry extended RCODE bits.
	dns.Rcode = RcodeSuccess
	compression := compressionMap{int: make(map[string]uint16)}
	prefix, err := dns.packBufferWithCompressionMap(buf, compression, true)
	if err != nil {
		return nil, true
	}
	off := len(prefix)
	kept := make([]RR, 0, fit)
	for i, key := range append(required, other...) {
		for _, rr := range sets[key] {
			_, off, err = packRR(kind.forPack(rr), buf, off, compression, true)
			if err != nil || off > size {
				return kept, i < len(required)
			}
		}
		kept = append(kept, sets[key]...)
	}
	return kept, !additional && len(kept) < len(rrs)
}
