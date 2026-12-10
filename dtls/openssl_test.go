package dtls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// Cross-check with OpenSSL 3 (DTL-023, a test tool under D-22): both roles,
// and the exported SRTP keying material must be the same bytes on both
// sides. Skipped where openssl is missing or has no DTLS-SRTP.

func opensslOK(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	out, _ := exec.Command(bin, "s_client", "-help").CombinedOutput()
	if !bytes.Contains(out, []byte("use_srtp")) || !bytes.Contains(out, []byte("keymatexport")) {
		t.Skip("openssl without DTLS-SRTP")
	}
	return bin
}

func writePEM(t *testing.T, dir string, c *Certificate) (string, string) {
	t.Helper()
	cp, kp := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	der, err := x509.MarshalPKCS8PrivateKey(c.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.DER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cp, kp
}

// outLog is the tool's output, written by watch and read by the test.
type outLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *outLog) WriteString(s string) {
	l.mu.Lock()
	l.b.WriteString(s)
	l.mu.Unlock()
}

func (l *outLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

var keyingRe = regexp.MustCompile(`Keying material: ([0-9A-Fa-f]+)`)

// watch reads the tool's output for the keying material.
func watch(r io.Reader, got chan<- string, log *outLog) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		log.WriteString(line + "\n")
		if m := keyingRe.FindStringSubmatch(line); m != nil {
			got <- strings.ToLower(m[1])
		}
	}
}

// drive runs our Conn over a UDP socket until done or the deadline.
func drive(t *testing.T, c *Conn, pc net.PacketConn, peer net.Addr) {
	t.Helper()
	send := func(ds [][]byte, to net.Addr) {
		for _, d := range ds {
			if _, err := pc.WriteTo(d, to); err != nil {
				t.Fatal(err)
			}
		}
	}
	if peer != nil {
		send(c.Start(time.Now()), peer)
	} else {
		c.Start(time.Now())
	}
	buf := make([]byte, 65536)
	end := time.Now().Add(15 * time.Second)
	for !c.Done() && time.Now().Before(end) {
		_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if peer != nil {
				send(c.Timeout(time.Now()), peer)
			}
			continue
		}
		peer = from
		out, err := c.Handle(buf[:n], from.String(), time.Now())
		send(out, from)
		if err != nil {
			t.Fatalf("handshake: %v", err)
		}
	}
	if !c.Done() {
		t.Fatal("handshake did not finish")
	}
}

func material(k SRTPKeys, role Role) string {
	cl, sv := k.Local, k.Remote
	if role == Server {
		cl, sv = sv, cl
	}
	m := append(append(append(append([]byte(nil), cl[:16]...), sv[:16]...), cl[16:]...), sv[16:]...)
	return hex.EncodeToString(m)
}

func runOpenSSL(t *testing.T, bin string, args ...string) (chan string, *outLog, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...)
	stdin, _ := cmd.StdinPipe() // kept open: s_client quits on EOF
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	got := make(chan string, 1)
	log := &outLog{}
	go watch(out, got, log)
	return got, log, func() { _ = stdin.Close(); cancel(); _ = cmd.Wait() }
}

func srtpArgs(dir string, c *Certificate, t *testing.T) []string {
	cp, kp := writePEM(t, dir, c)
	return []string{"-dtls1_2", "-cert", cp, "-key", kp, "-use_srtp", "SRTP_AES128_CM_SHA1_80",
		"-keymatexport", "EXTRACTOR-dtls_srtp", "-keymatexportlen", "60", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"}
}

func waitKeying(t *testing.T, got chan string, log *outLog) string {
	t.Helper()
	select {
	case m := <-got:
		return m
	case <-time.After(10 * time.Second):
		t.Fatalf("no keying material from openssl:\n%s", log.String())
	}
	return ""
}

// req: DTL-023
func TestOpenSSLServer(t *testing.T) {
	bin := opensslOK(t)
	ours, theirs := mustCert(t), mustCert(t)
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.LocalAddr().String()
	_ = probe.Close()
	args := append([]string{"s_server", "-accept", addr, "-verify", "1", "-naccept", "1"}, srtpArgs(t.TempDir(), theirs, t)...)
	got, log, stop := runOpenSSL(t, bin, args...)
	defer stop()
	time.Sleep(300 * time.Millisecond) // s_server binds
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	peer, _ := net.ResolveUDPAddr("udp", addr)
	c := New(Config{Role: Client, Cert: ours, PeerFingerprints: []Fingerprint{theirs.Fingerprint()}})
	drive(t, c, pc, peer)
	k, _ := c.Keys()
	if m := waitKeying(t, got, log); m != material(k, Client) {
		t.Fatalf("keying material differs\nopenssl %s\nours    %s", m, material(k, Client))
	}
	if !strings.Contains(log.String(), "SRTP_AES128_CM_SHA1_80") && !strings.Contains(log.String(), "SRTP Extension negotiated") {
		t.Logf("openssl output:\n%s", log.String())
	}
}

// req: DTL-023
func TestOpenSSLClient(t *testing.T) {
	bin := opensslOK(t)
	ours, theirs := mustCert(t), mustCert(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	args := append([]string{"s_client", "-connect", pc.LocalAddr().String()}, srtpArgs(t.TempDir(), theirs, t)...)
	got, log, stop := runOpenSSL(t, bin, args...)
	defer stop()
	s := New(Config{Role: Server, Cert: ours, PeerFingerprints: []Fingerprint{theirs.Fingerprint()}})
	drive(t, s, pc, nil)
	k, _ := s.Keys()
	if m := waitKeying(t, got, log); m != material(k, Server) {
		t.Fatalf("keying material differs\nopenssl %s\nours    %s", m, material(k, Server))
	}
	if !s.EMS() {
		t.Error("OpenSSL 3 sends extended_master_secret; not used")
	}
}
