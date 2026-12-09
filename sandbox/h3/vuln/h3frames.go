package main

import (
	"errors"
	"fmt"
	"io"
)

const (
	h3FrameData     uint64 = 0x00
	h3FrameHeaders  uint64 = 0x01
	h3FrameSettings uint64 = 0x04

	h3StreamControl uint64 = 0x00

	h3SettingQPACKMaxTableCapacity uint64 = 0x01
	h3SettingQPACKBlockedStreams   uint64 = 0x07
)

var errH3FrameTooLarge = errors.New("h3lab: frame exceeds limit")

func appendVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return append(dst, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(dst, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(dst, byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func consumeVarint(b []byte) (uint64, []byte, error) {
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

func readVarint(r io.Reader) (uint64, error) {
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
	v, _, err := consumeVarint(buf)
	return v, err
}

func writeFrame(w io.Writer, frameType uint64, payload []byte) error {
	head := appendVarint(nil, frameType)
	head = appendVarint(head, uint64(len(payload)))
	if _, err := w.Write(head); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

func readFrame(r io.Reader, maxLen uint64) (uint64, []byte, error) {
	frameType, err := readVarint(r)
	if err != nil {
		return 0, nil, err
	}
	length, err := readVarint(r)
	if err != nil {
		return 0, nil, err
	}
	if maxLen > 0 && length > maxLen {
		return frameType, nil, fmt.Errorf("%w: %d", errH3FrameTooLarge, length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return frameType, nil, err
	}
	return frameType, payload, nil
}

func staticSettings() []byte {
	var out []byte
	out = appendVarint(out, h3SettingQPACKMaxTableCapacity)
	out = appendVarint(out, 0)
	out = appendVarint(out, h3SettingQPACKBlockedStreams)
	out = appendVarint(out, 0)
	return out
}
