package dns

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func signedTsigMessage(t testing.TB, m *Msg, requestMAC string) *Msg {
	t.Helper()
	wire, _, err := TsigGenerate(m, testSecret, requestMAC, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestTsigMACSizes(t *testing.T) {
	for _, tc := range []struct {
		algorithm     string
		minimum, full int
	}{
		{HmacSHA1, 10, 20},
		{HmacSHA224, 14, 28},
		{HmacSHA256, 16, 32},
		{HmacSHA384, 24, 48},
		{HmacSHA512, 32, 64},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			m := signedTsigMessage(t, newTsig(tc.algorithm), "")
			ts := m.IsTsig()
			if int(ts.MACSize) != tc.full {
				t.Fatalf("generated %d bytes, want %d", ts.MACSize, tc.full)
			}
			// MAC Size and RDLENGTH are excluded from the digest (RFC 8945 §4.3.3).
			padded := ts.MAC + strings.Repeat("00", 65-tc.full)
			for size := 0; size <= 65; size++ {
				ts.MACSize, ts.MAC = uint16(size), padded[:2*size]
				var want error
				switch {
				case size < tc.minimum || size > tc.full:
					want = ErrTsigMACSize
				case size < tc.full:
					want = ErrTsigTrunc
				}
				if err := TsigVerify(packRequest(t, m), testSecret, "", false); err != want {
					t.Errorf("size %d: got %v, want %v", size, err, want)
				}
			}
		})
	}
}

func TestTsigMACEncoding(t *testing.T) {
	key := tsigHMACProvider(testSecret)
	ts := &TSIG{Algorithm: HmacSHA256, MACSize: 32}
	mac, err := key.Generate(nil, ts)
	if err != nil {
		t.Fatal(err)
	}
	valid := hex.EncodeToString(mac)
	for _, s := range []string{valid[:63], valid[:62], valid + "00", "zz" + valid[2:]} {
		ts.MAC = s
		if err := key.Verify(nil, ts); err != ErrTsigMACSize {
			t.Errorf("MAC %q: got %v, want ErrTsigMACSize", s, err)
		}
	}
	ts.MAC, ts.MACSize = valid, 31
	if err := key.Verify(nil, ts); err != ErrTsigMACSize {
		t.Errorf("wrong size for valid MAC: got %v, want ErrTsigMACSize", err)
	}

	m := signedTsigMessage(t, newTsig(HmacSHA256), "")
	for _, size := range []uint16{31, 33, 40} {
		m.IsTsig().MACSize = size // leave the 32 MAC octets in place
		if err := TsigVerify(packRequest(t, m), testSecret, "", false); err != ErrTsigMACSize {
			t.Errorf("wire size %d: got %v, want ErrTsigMACSize", size, err)
		}
	}
}

func TestTsigTruncationOrder(t *testing.T) {
	m := signedTsigMessage(t, newTsig(HmacSHA256), "")
	ts := m.IsTsig()
	ts.MACSize, ts.MAC = 16, ts.MAC[:32]
	keys := tsigSecretProvider{"example.": testSecret}
	wire := packRequest(t, m)
	if err := tsigVerify(wire, keys, "", false, ts.TimeSigned+301); err != ErrTime {
		t.Errorf("expired prefix: got %v, want ErrTime", err)
	}
	if err := TsigVerifyWithProvider(wire, keys, "", false); err != ErrTsigTrunc {
		t.Errorf("valid prefix: got %v, want ErrTsigTrunc", err)
	}
	m.Question[0].Qtype = TypeAAAA
	if err := tsigVerify(packRequest(t, m), keys, "", false, ts.TimeSigned+301); err != ErrSig {
		t.Errorf("incorrect prefix: got %v, want ErrSig", err)
	}
}

func TestTsigCustomMACSize(t *testing.T) {
	// This provider's four-octet test token is not an HMAC.
	m := new(Msg).SetTsig(testGoodKeyName, "custom.", 300, time.Now().Unix())
	p := new(testProvider)
	wire, _, err := TsigGenerateWithProvider(m, p, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := TsigVerifyWithProvider(wire, p, "", false); err != nil {
		t.Fatal(err)
	}
}

func TestTsigSignedErrors(t *testing.T) {
	q := signedTsigMessage(t, newTsig(HmacSHA256), "")
	req := q.IsTsig()
	reply := func(code uint16, other string) *Msg {
		r := new(Msg).SetRcode(q, RcodeNotAuth)
		r.SetTsig(req.Hdr.Name, req.Algorithm, req.Fudge, int64(req.TimeSigned))
		ts := r.IsTsig()
		ts.Error, ts.OtherLen, ts.OtherData = code, uint16(len(other)/2), other
		return signedTsigMessage(t, r, req.MAC)
	}
	serverTime := fmt.Sprintf("%012x", req.TimeSigned+3600)
	for _, tc := range []struct {
		name  string
		code  uint16
		other string
		want  error
	}{
		{"BADKEY", RcodeBadKey, "", ErrAuth},
		{"BADSIG", RcodeBadSig, "", ErrAuth},
		{"BADTIME", RcodeBadTime, serverTime, ErrTime},
		{"BADTIME missing server time", RcodeBadTime, "", ErrFormat},
		{"BADTIME short server time", RcodeBadTime, "1234", ErrFormat},
		{"BADTRUNC", RcodeBadTrunc, "", ErrTsigTrunc},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := reply(tc.code, tc.other)
			if err := TsigVerify(packRequest(t, r), testSecret, req.MAC, false); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	r := reply(RcodeBadTime, serverTime)
	if err := TsigVerify(packRequest(t, r), testSecret, "", false); err != ErrSig {
		t.Errorf("missing request MAC: got %v, want ErrSig", err)
	}
	ts := r.IsTsig()
	ts.OtherData = "000000000000"
	if err := TsigVerify(packRequest(t, r), testSecret, req.MAC, false); err != ErrSig {
		t.Errorf("changed server time: got %v, want ErrSig", err)
	}
	ts.OtherData = serverTime
	for _, size := range []uint16{16, 9, 0} {
		ts.MACSize, ts.MAC = size, ts.MAC[:2*size]
		want := ErrTsigMACSize
		switch size {
		case 16:
			want = ErrTsigTrunc
		case 0:
			want = ErrAuth
		}
		if err := TsigVerify(packRequest(t, r), testSecret, req.MAC, false); err != want {
			t.Errorf("BADTIME with MAC size %d: got %v, want %v", size, err, want)
		}
	}
	// BIND can send BADTRUNC without a signature. Do not treat it as
	// an authenticated indication of the peer's truncation policy.
	r = reply(RcodeBadTrunc, "")
	r.IsTsig().MACSize, r.IsTsig().MAC = 0, ""
	if err := TsigVerify(packRequest(t, r), testSecret, req.MAC, false); err != ErrAuth {
		t.Errorf("unsigned BADTRUNC: got %v, want ErrAuth", err)
	}
}

type acceptAllTsigProvider struct{}

func (acceptAllTsigProvider) Generate([]byte, *TSIG) ([]byte, error) { return nil, nil }
func (acceptAllTsigProvider) Verify([]byte, *TSIG) error             { return nil }

func TestTsigKeyCheckBeforeEmptyMACAndNilProvider(t *testing.T) {
	// RFC 8945 §5.2: key/algorithm errors precede empty-MAC checks.
	for _, tc := range []struct {
		alg, key string
		want     error
	}{
		{HmacSHA256, "other.", ErrSecret},
		{"hmac-unknown.", "example.", ErrKeyAlg},
	} {
		wire := packRequest(t, newTsig(tc.alg))
		if err := TsigVerifyWithProvider(wire, tsigSecretProvider{tc.key: testSecret}, "", false); err != tc.want {
			t.Errorf("%s: got %v, want %v", tc.alg, err, tc.want)
		}
	}

	// No provider may accept an empty MAC on a non-error message.
	wire := packRequest(t, newTsig(HmacSHA256))
	if err := TsigVerifyWithProvider(wire, acceptAllTsigProvider{}, "", false); err != ErrTsigMACSize {
		t.Errorf("accept-all provider with empty MAC: got %v, want ErrTsigMACSize", err)
	}

	// Nil provider must return ErrSecret without panicking, while unsigned BADKEY still returns ErrAuth / packs.
	if _, _, err := TsigGenerateWithProvider(newTsig(HmacSHA256), nil, "", false); err != ErrSecret {
		t.Errorf("TsigGenerateWithProvider(nil): got %v, want ErrSecret", err)
	}
	if err := TsigVerifyWithProvider(wire, nil, "", false); err != ErrSecret {
		t.Errorf("TsigVerifyWithProvider(nil): got %v, want ErrSecret", err)
	}
	badKey := new(Msg).SetRcode(newTsig(HmacSHA256), RcodeNotAuth)
	badKey.SetTsig("example.", HmacSHA256, 300, time.Now().Unix())
	badKey.IsTsig().Error = RcodeBadKey
	badKeyWire, _, err := TsigGenerateWithProvider(badKey, nil, "", false)
	if err != nil {
		t.Fatalf("unsigned BADKEY with nil provider: %v", err)
	}
	if err := TsigVerifyWithProvider(badKeyWire, nil, "", false); err != ErrAuth {
		t.Errorf("verify unsigned BADKEY with nil provider: got %v, want ErrAuth", err)
	}
}

func TestTsigTimersOnlyCannotAuthenticateBadTime(t *testing.T) {
	q := signedTsigMessage(t, newTsig(HmacSHA256), "")
	req := q.IsTsig()
	r := new(Msg).SetRcode(q, RcodeNotAuth).SetTsig(req.Hdr.Name, req.Algorithm, req.Fudge, int64(req.TimeSigned))
	wire, _, err := TsigGenerate(r, testSecret, req.MAC, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	// RFC 8945 §5.3.1. Only Time Signed and Fudge are covered here.
	ts := r.IsTsig()
	ts.Error, ts.OtherLen, ts.OtherData = RcodeBadTime, 6, "000000000001"
	if err := TsigVerify(packRequest(t, r), testSecret, req.MAC, true); err != ErrAuth {
		t.Errorf("unsigned error fields: got %v, want ErrAuth", err)
	}
}

func TestTsigMissingOrMisplaced(t *testing.T) {
	q := new(Msg).SetQuestion("example.", TypeA)
	for _, rcode := range []int{RcodeSuccess, RcodeNotAuth} {
		r := new(Msg).SetRcode(q, rcode)
		for _, opt := range []bool{false, true} {
			if opt {
				r.SetEdns0(1232, false)
			}
			if err := TsigVerify(packRequest(t, r), testSecret, "", false); err != ErrNoSig {
				t.Errorf("rcode %d, %d additional records: got %v, want ErrNoSig", rcode, len(r.Extra), err)
			}
		}
	}
	ts := newTsig(HmacSHA256).IsTsig()
	opt := new(Msg).SetEdns0(1232, false).IsEdns0()
	for _, extra := range [][]RR{{ts, opt}, {ts, ts}} {
		q.Extra = extra
		if err := TsigVerify(packRequest(t, q), testSecret, "", false); err != ErrFormat {
			t.Errorf("misplaced TSIG: got %v, want ErrFormat", err)
		}
	}
}

func TestTsigGenerateMissing(t *testing.T) {
	for _, m := range []*Msg{nil, {}, {Extra: []RR{nil}}, newTsig(HmacSHA256).SetEdns0(1232, false)} {
		wire, mac, err := TsigGenerate(m, testSecret, "", false)
		if wire != nil || mac != "" || err != ErrNoSig {
			t.Errorf("TsigGenerate: got (%x, %q, %v), want (nil, empty, ErrNoSig)", wire, mac, err)
		}
		wire, mac, err = TsigGenerateWithProvider(m, new(testProvider), "", false)
		if wire != nil || mac != "" || err != ErrNoSig {
			t.Errorf("TsigGenerateWithProvider: got (%x, %q, %v), want (nil, empty, ErrNoSig)", wire, mac, err)
		}
	}
}

func TestTsigVerifyReadOnly(t *testing.T) {
	m := signedTsigMessage(t, newTsig(HmacSHA256), "")
	m.Id++ // forwarded ID differs from Original ID
	for _, tc := range []struct {
		key  string
		want error
	}{
		{testSecret, nil},
		{tsigSecret["axfr."], ErrSig},
		{"", ErrSecret},
	} {
		wire := packRequest(t, m)
		original := bytes.Clone(wire)
		if err := TsigVerify(wire, tc.key, "", false); err != tc.want {
			t.Errorf("TsigVerify: got %v, want %v", err, tc.want)
		}
		if !bytes.Equal(wire, original) {
			t.Error("TsigVerify changed the wire message")
		}
		if err := TsigVerifyWithProvider(wire, tsigHMACProvider(tc.key), "", false); err != tc.want {
			t.Errorf("TsigVerifyWithProvider: got %v, want %v", err, tc.want)
		}
		if !bytes.Equal(wire, original) {
			t.Error("TsigVerifyWithProvider changed the wire message")
		}
	}
}

func TestTsigVerifyConcurrent(t *testing.T) {
	wire, _, err := TsigGenerate(newTsig(HmacSHA256), testSecret, "", false)
	if err != nil {
		t.Fatal(err)
	}
	wire[0] ^= 1
	original := bytes.Clone(wire)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if err := TsigVerify(wire, testSecret, "", false); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if !bytes.Equal(wire, original) {
		t.Error("concurrent verification changed the wire message")
	}
}

func TestTsigZeroTimers(t *testing.T) {
	// Independent HMAC-SHA256 vectors for wireMsg with zero Fudge (RFC 8945 §4.3.3.1).
	for _, tc := range []struct {
		signed uint64
		mac    string
	}{
		{timeSigned, "d642a4b0725f19d0483f7ca0c75a97efb2b8ffd01ca7b57e1373b3fff1d9d26e"},
		{0, "509edfd5036c59032a5c4d9b3badc063346c0474332af9c5517fc08365e7e18f"},
	} {
		wire, err := hex.DecodeString(fmt.Sprintf(wireMsg, tc.signed))
		if err != nil {
			t.Fatal(err)
		}
		// The last 42 octets start at Fudge, followed by MAC Size and MAC.
		tail := wire[len(wire)-42:]
		binary.BigEndian.PutUint16(tail, 0)
		if _, err := hex.Decode(tail[4:36], []byte(tc.mac)); err != nil {
			t.Fatal(err)
		}
		times := []uint64{tc.signed, tc.signed + 1}
		if tc.signed > 0 {
			times = append(times, tc.signed-1)
		}
		for _, now := range times {
			var want error
			if now != tc.signed {
				want = ErrTime
			}
			if err := tsigVerify(wire, tsigHMACProvider(testSecret), "", false, now); err != want {
				t.Errorf("signed %d, now %d: got %v, want %v", tc.signed, now, err, want)
			}
		}
	}
	m := new(Msg).SetTsig("example.", HmacSHA256, 0, 0)
	if ts := signedTsigMessage(t, m, "").IsTsig(); ts.Fudge != 300 || ts.TimeSigned == 0 {
		t.Errorf("signing defaults missing: %v", ts)
	}
}

func TestTsigEmptySecret(t *testing.T) {
	query := func() *Msg { return new(Msg).SetTsig("axfr.", HmacSHA256, 300, time.Now().Unix()) }
	wire := packRequest(t, signedTsigMessage(t, query(), ""))
	for _, secret := range []string{"", "\r\n", " ", "\t", "=", "==="} {
		if _, _, err := TsigGenerate(query(), secret, "", false); err != ErrSecret {
			t.Errorf("TsigGenerate: got %v, want ErrSecret", err)
		}
		if err := TsigVerify(wire, secret, "", false); err != ErrSecret {
			t.Errorf("TsigVerify: got %v, want ErrSecret", err)
		}
	}
	s := &Server{TsigSecret: map[string]string{"axfr.": ""}}
	if _, _, err := TsigGenerateWithProvider(query(), s.tsigProvider(), "", false); err != ErrSecret {
		t.Errorf("map signing: got %v, want ErrSecret", err)
	}
	if err := TsigVerifyWithProvider(wire, s.tsigProvider(), "", false); err != ErrSecret {
		t.Errorf("map verification: got %v, want ErrSecret", err)
	}
}

func FuzzTsigVerifyRDATA(f *testing.F) {
	wire, err := hex.DecodeString(fmt.Sprintf(wireMsg, timeSigned))
	if err != nil {
		f.Fatal(err)
	}
	var m Msg
	if err := m.Unpack(wire); err != nil {
		f.Fatal(err)
	}
	off := len(wire) - int(m.IsTsig().Hdr.Rdlength)
	rdata := wire[off:]
	f.Add(rdata)
	f.Add(rdata[:len(rdata)-1])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxMsgSize-off {
			return
		}
		msg := append(bytes.Clone(wire[:off]), data...)
		binary.BigEndian.PutUint16(msg[off-2:], uint16(len(data)))
		before := bytes.Clone(msg)
		_ = TsigVerify(msg, testSecret, "", false)
		if !bytes.Equal(msg, before) {
			t.Fatal("verification changed its input")
		}
	})
}
