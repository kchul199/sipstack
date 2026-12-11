package dtls

import (
	"testing"
	"time"
)

// Fuzzers for the record, handshake and extension parsers (DTL-019). The
// nightly CI job runs them longer.

// req: DTL-019
func FuzzRecords(f *testing.F) {
	c := New(Config{Role: Client, Cert: mustCert(f)})
	f.Add(c.Start(time.Unix(0, 0))[0])
	f.Add([]byte{22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		recs, _ := parseRecords(b)
		for _, r := range recs {
			if len(r.body) > maxRecord {
				t.Fatal("record over the limit")
			}
		}
		Classify(b)
	})
}

// req: DTL-019
func FuzzHandshake(f *testing.F) {
	cert := mustCert(f)
	c := New(Config{Role: Client, Cert: cert})
	ch := c.Start(time.Unix(0, 0))[0]
	f.Add(ch, true)
	s := New(Config{Role: Server, Cert: cert})
	s.Start(time.Unix(0, 0))
	hv, _ := s.Handle(ch, "a", time.Unix(0, 0))
	f.Add(hv[0], false)
	f.Fuzz(func(t *testing.T, b []byte, server bool) {
		role := Client
		if server {
			role = Server
		}
		x := New(Config{Role: role, Cert: cert, MaxReassembly: 4096})
		now := time.Unix(0, 0)
		x.Start(now)
		for i := 0; i < 3; i++ { // the same datagram again: duplicates and retransmissions
			if _, err := x.Handle(b, "a", now); err != nil {
				return
			}
			x.Timeout(now.Add(time.Duration(i+1) * time.Second))
		}
		if x.buffered > 4096 {
			t.Fatal("buffered past the limit")
		}
	})
}

// req: DTL-019
func FuzzExtensions(f *testing.F) {
	f.Add(with16(nil, func(b []byte) []byte { return append(b, clientExts([]uint16{1, 2})...) }))
	f.Add(marshalServerHello(make([]byte, 32), 1, helloAnswer{ems: true, reneg: true, points: true}))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseExts(b)
		_, _ = parseClientHello(b)
		_, _ = parseServerHello(b)
		_, _ = parseServerKeyExchange(b)
		_, _ = parseCertificate(b)
		_ = parseCertificateRequest(b)
		_, _, _ = parseSigned(b)
		_, _ = ParseFingerprint(string(b))
	})
}
