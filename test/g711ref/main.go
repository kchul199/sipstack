// Command g711ref compares the media package's G.711 with an independent
// implementation (ffmpeg's pcm_mulaw/pcm_alaw, from libavcodec) over every
// input: all 256 codes decoded and all 65536 linear samples encoded. It writes
// the inputs and our outputs; the shell wrapper runs ffmpeg and compares.
//
//	go run ./test/g711ref <dir>
package main

import (
	"encoding/binary"
	"os"
	"path/filepath"

	"sipstack/media"
)

func main() {
	dir := os.Args[1]
	codes := make([]byte, 256)
	for i := range codes {
		codes[i] = byte(i)
	}
	lin := make([]byte, 65536*2)
	for i := 0; i < 65536; i++ {
		binary.LittleEndian.PutUint16(lin[2*i:], uint16(int16(i-32768)))
	}
	must(os.WriteFile(filepath.Join(dir, "codes.raw"), codes, 0o600))
	must(os.WriteFile(filepath.Join(dir, "lin.raw"), lin, 0o600))
	for _, law := range []string{"mulaw", "alaw"} {
		dec := make([]byte, 512)
		for i := 0; i < 256; i++ {
			v := media.DecodeULaw(byte(i))
			if law == "alaw" {
				v = media.DecodeALaw(byte(i))
			}
			binary.LittleEndian.PutUint16(dec[2*i:], uint16(v))
		}
		enc := make([]byte, 65536)
		for i := 0; i < 65536; i++ {
			s := int16(i - 32768)
			if law == "alaw" {
				enc[i] = media.EncodeALaw(s)
			} else {
				enc[i] = media.EncodeULaw(s)
			}
		}
		must(os.WriteFile(filepath.Join(dir, "ours-dec-"+law+".raw"), dec, 0o600))
		must(os.WriteFile(filepath.Join(dir, "ours-enc-"+law+".raw"), enc, 0o600))
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
