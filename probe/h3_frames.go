package probe

import (
	"errors"
	"fmt"
	"io"
)

// HTTP/3 frame and stream types (RFC 9114). The client intentionally speaks
// the frame layer directly instead of using an http3 stack: the probe must
// control duplicate pseudo-headers, framing order and DATA placement byte for
// byte, and the qpack encoder below stays on the static table only.
const (
	H3FrameData     uint64 = 0x00
	H3FrameHeaders  uint64 = 0x01
	H3FrameCancel   uint64 = 0x03
	H3FrameSettings uint64 = 0x04
	H3FramePush     uint64 = 0x05
	H3FrameGoAway   uint64 = 0x07

	H3StreamControl uint64 = 0x00
	H3StreamPush    uint64 = 0x01
	H3StreamEncoder uint64 = 0x02
	H3StreamDecoder uint64 = 0x03

	// SETTINGS_QPACK_MAX_TABLE_CAPACITY and SETTINGS_QPACK_BLOCKED_STREAMS.
	H3SettingQPACKMaxTableCapacity uint64 = 0x01
	H3SettingQPACKBlockedStreams   uint64 = 0x07
)

// errH3FrameTooLarge bounds a peer frame before it is buffered.
var errH3FrameTooLarge = errors.New("probe: HTTP/3 frame exceeds the configured limit")

// appendQUICVarint encodes v using the QUIC variable-length integer format.
func appendQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return append(dst, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(dst, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(dst,
			byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

// consumeQUICVarint decodes one varint from b and returns the rest.
func consumeQUICVarint(b []byte) (uint64, []byte, error) {
	if len(b) == 0 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	size := 1 << (b[0] >> 6)
	if len(b) < size {
		return 0, nil, io.ErrUnexpectedEOF
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < size; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, b[size:], nil
}

func readQUICVarint(r io.Reader) (uint64, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return 0, err
	}
	size := 1 << (first[0] >> 6)
	buf := make([]byte, size)
	buf[0] = first[0]
	if size > 1 {
		if _, err := io.ReadFull(r, buf[1:]); err != nil {
			return 0, err
		}
	}
	v, _, err := consumeQUICVarint(buf)
	return v, err
}

// writeH3Frame writes one type/length/payload frame.
func writeH3Frame(w io.Writer, frameType uint64, payload []byte) error {
	head := appendQUICVarint(nil, frameType)
	head = appendQUICVarint(head, uint64(len(payload)))
	if _, err := w.Write(head); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

// readH3Frame reads one frame, refusing payloads above maxLen.
func readH3Frame(r io.Reader, maxLen uint64) (uint64, []byte, error) {
	frameType, err := readQUICVarint(r)
	if err != nil {
		return 0, nil, err
	}
	length, err := readQUICVarint(r)
	if err != nil {
		return 0, nil, err
	}
	if maxLen > 0 && length > maxLen {
		return frameType, nil, fmt.Errorf("%w: %d > %d", errH3FrameTooLarge, length, maxLen)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return frameType, nil, err
	}
	return frameType, payload, nil
}

// h3SettingsStaticOnly is the client SETTINGS payload: no QPACK dynamic table
// and no blocked streams. QPACK is limited to the static table on this stage.
func h3SettingsStaticOnly() []byte {
	var out []byte
	out = appendQUICVarint(out, H3SettingQPACKMaxTableCapacity)
	out = appendQUICVarint(out, 0)
	out = appendQUICVarint(out, H3SettingQPACKBlockedStreams)
	out = appendQUICVarint(out, 0)
	return out
}
