package dns

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

// BIND 9 ARM §3.5.6, $GENERATE. Parse start-stop[/step] up front,
// then substitute the iterator in the rest of the line on demand.
func (zp *ZoneParser) generate(l lex) (RR, bool) {
	token := l.token
	step := uint64(1)
	if i := strings.IndexByte(token, '/'); i >= 0 {
		s, err := strconv.ParseUint(token[i+1:], 10, 31)
		if err != nil || s == 0 {
			return zp.setParseError("bad step in $GENERATE range", l)
		}

		step = s
		token = token[:i]
	}

	startStr, endStr, ok := strings.Cut(token, "-")
	if !ok {
		return zp.setParseError("bad start-stop in $GENERATE range", l)
	}

	start, err := strconv.ParseUint(startStr, 10, 31)
	if err != nil {
		return zp.setParseError("bad start in $GENERATE range", l)
	}

	end, err := strconv.ParseUint(endStr, 10, 31)
	if errors.Is(err, strconv.ErrSyntax) {
		return zp.setParseError("bad stop in $GENERATE range", l)
	}
	if err != nil || end < start || (end-start)/step > 65535 {
		return zp.setParseError("bad range in $GENERATE range", l)
	}
	// Check offsets against the last value that will actually be emitted.
	end -= (end - start) % step

	// _BLANK
	l, ok = zp.c.Next()
	if !ok || l.value != zBlank {
		return zp.setParseError("garbage after $GENERATE range", l)
	}

	var s strings.Builder
	for l, ok := zp.c.Next(); ok; l, ok = zp.c.Next() {
		if l.err {
			return zp.setParseError("bad data in $GENERATE directive", l)
		}
		if l.value == zNewline {
			break
		}

		s.WriteString(l.token)
	}
	if zp.c.Err() != nil {
		return nil, false
	}
	if s.Len() == 0 {
		return zp.setParseError("missing $GENERATE template", l)
	}

	r := &generateReader{
		s: s.String(),

		cur:   int64(start),
		start: int64(start),
		end:   int64(end),
		step:  int64(step),

		file: zp.file,
		lex:  l,
	}
	zp.sub = NewZoneParser(r, zp.origin, zp.file)
	zp.sub.includeDepth, zp.sub.includeAllowed = zp.includeDepth, zp.includeAllowed
	zp.sub.SetIncludeFS(zp.fsys)
	zp.sub.generated = true
	zp.sub.defttl = zp.defttl
	if zp.sub.defttl == nil {
		zp.sub.SetDefaultTTL(defaultTtl)
	}
	return nil, false
}

type generateReader struct {
	s  string
	si int

	cur   int64
	start int64
	end   int64
	step  int64

	mod bytes.Buffer

	eof bool

	file string
	lex  lex
}

func (r *generateReader) parseError(msg string, end int) *ParseError {
	r.eof = true // Make errors sticky.

	l := r.lex
	l.token = r.s[r.si-1 : end]
	l.column += r.si // l.column starts one zBLANK before r.s

	return &ParseError{file: r.file, err: msg, lex: l}
}

func (r *generateReader) Read(p []byte) (int, error) {
	for i := range p {
		b, err := r.ReadByte()
		if err != nil {
			return i, err
		}
		p[i] = b
	}
	return len(p), nil
}

func (r *generateReader) ReadByte() (byte, error) {
	if r.eof {
		return 0, io.EOF
	}
	if r.mod.Len() > 0 {
		return r.mod.ReadByte()
	}

	if r.si >= len(r.s) {
		r.si = 0
		r.eof = r.step > r.end-r.cur
		if !r.eof {
			r.cur += r.step
		}
		return '\n', nil
	}

	si := r.si
	r.si++

	switch r.s[si] {
	case '\\':
		// Only \$ belongs to $GENERATE. Leave other escapes for the
		// zone lexer (RFC 1035 §5.1).
		if r.si < len(r.s) {
			r.si++
			if r.s[si+1] == '$' {
				return '$', nil
			}
			r.mod.WriteString(r.s[si:r.si])
			return r.mod.ReadByte()
		}
		return '\\', nil
	case '$':
		mod := "%d"

		if si >= len(r.s)-1 {
			// End of the string
			fmt.Fprintf(&r.mod, mod, r.cur)
			return r.mod.ReadByte()
		}

		if r.s[si+1] == '$' {
			r.si++
			return '$', nil
		}

		var offset int64

		// Search for { and }
		if r.s[si+1] == '{' {
			// Modifier block
			sep := strings.Index(r.s[si+2:], "}")
			if sep < 0 {
				return 0, r.parseError("bad modifier in $GENERATE", len(r.s))
			}

			var errMsg string
			mod, offset, errMsg = modToPrintf(r.s[si+2 : si+2+sep])
			if errMsg != "" {
				return 0, r.parseError(errMsg, si+3+sep)
			}
			if offset < -r.start || offset > math.MaxInt32-r.end {
				return 0, r.parseError("bad offset in $GENERATE", si+3+sep)
			}

			r.si += 2 + sep // Jump to it
		}

		fmt.Fprintf(&r.mod, mod, r.cur+offset)
		return r.mod.ReadByte()
	default:
		return r.s[si], nil
	}
}

// Convert a $GENERATE modifier 0,0,d to something Printf can deal with.
func modToPrintf(s string) (string, int64, string) {
	// Modifier is { offset [ ,width [ ,base ] ] } - provide default
	// values for optional width and type, if necessary.
	offStr, s, ok0 := strings.Cut(s, ",")
	widthStr, s, ok1 := strings.Cut(s, ",")
	base, _, ok2 := strings.Cut(s, ",")
	if !ok0 {
		widthStr = "0"
	}
	if !ok1 {
		base = "d"
	}
	if ok2 {
		return "", 0, "bad modifier in $GENERATE"
	}

	switch base {
	case "o", "d", "x", "X":
	default:
		return "", 0, "bad base in $GENERATE"
	}

	offset, err := strconv.ParseInt(offStr, 10, 64)
	if err != nil {
		return "", 0, "bad offset in $GENERATE"
	}

	width, err := strconv.ParseUint(widthStr, 10, 8)
	if err != nil {
		return "", 0, "bad width in $GENERATE"
	}

	if width == 0 {
		return "%" + base, offset, ""
	}

	return "%0" + widthStr + base, offset, ""
}
