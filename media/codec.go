package media

// codecState turns received payloads into application frames and back, for
// G.711 and G.722 at either application rate (COD-010, VBG-030). The receive
// half runs on the receive goroutine, the send half on the tick with the
// session locked; they share nothing.
type codecState struct {
	dec    *G722Decoder
	rxUp   Up2
	rxDown Down2
	rxWide [maxPacketSamples * 2]int16
	enc    *G722Encoder
	txUp   Up2
	txDown Down2
	txBuf  [WideSamples]int16
}

// appFrame is the application frame size: 20 ms at 8 or 16 kHz.
func (s *Session) appFrame() int {
	if s.cfg.Wide {
		return WideSamples
	}
	return FrameSamples
}

// decode writes the audio of src (payload type pt, len(src) clock ticks) to
// dst at 16 kHz when wide, 8 kHz otherwise.
func (c *codecState) decode(dst []int16, pt uint8, src []byte, wide bool) {
	switch pt {
	case PTG722:
		if c.dec == nil {
			c.dec = NewG722Decoder()
		}
		if wide {
			c.dec.Decode(dst, src)
			return
		}
		w := c.rxWide[:2*len(src)]
		c.dec.Decode(w, src)
		c.rxDown.Process(dst, w)
	default:
		n := dst[:len(src)]
		if wide {
			n = c.rxWide[:len(src)]
		}
		if pt == 8 {
			DecodeALawFrame(n, src)
		} else {
			DecodeULawFrame(n, src)
		}
		if wide {
			c.rxUp.Process(dst, n)
		}
	}
}

// encode codes one application frame pcm into dst (FrameSamples bytes).
func (c *codecState) encode(dst []byte, pt uint8, pcm []int16, wide bool) {
	switch pt {
	case PTG722:
		if c.enc == nil {
			c.enc = NewG722Encoder()
		}
		w := pcm
		if !wide {
			w = c.txBuf[:2*len(pcm)]
			c.txUp.Process(w, pcm)
		}
		c.enc.Encode(dst, w)
	default:
		n := pcm
		if wide {
			n = c.txBuf[:len(pcm)/2]
			c.txDown.Process(n, pcm)
		}
		if pt == 8 {
			EncodeALawFrame(dst, n)
		} else {
			EncodeULawFrame(dst, n)
		}
	}
}
