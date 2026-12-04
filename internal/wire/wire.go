// Package wire implements length-prefixed framing over a byte stream (TCP).
//
// Frame layout:
//
//	[ length: 4 bytes big-endian ][ type: 1 byte ][ payload ]
//	length = 1 + len(payload), and 1 <= length <= MaxFrame
//
// TCP is a byte stream with no message boundaries, so every frame carries
// its own length. The length is validated BEFORE any allocation so a peer
// cannot make us allocate up to 4 GiB with a forged header.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// MaxFrame is the largest allowed value of the length field (type + payload).
	MaxFrame = 1 << 16

	headerLen = 4

	TypeChatPlain    byte = 0x01
	TypePubKey       byte = 0x02
	TypeKeyInit      byte = 0x03
	TypeKeyResponse  byte = 0x04
	TypeKeyTransport byte = 0x05
	TypeChatSecure   byte = 0x06
	TypeAbort        byte = 0x07
)

var (
	ErrFrameTooLarge = errors.New("wire: frame too large")
	ErrEmptyFrame    = errors.New("wire: empty frame (length 0)")
)

// WriteFrame encodes one frame into a single buffer and sends it with ONE
// Write call. The caller must serialize concurrent writers (session does
// this with writeMu); wire itself has no locking.
func WriteFrame(w io.Writer, typ byte, payload []byte) error {
	length := 1 + len(payload)
	if length > MaxFrame {
		return ErrFrameTooLarge
	}
	buf := make([]byte, headerLen+length)
	binary.BigEndian.PutUint32(buf[:headerLen], uint32(length))
	buf[headerLen] = typ
	copy(buf[headerLen+1:], payload)
	_, err := w.Write(buf) // io.Writer contract: short write => non-nil error
	return err
}

// ReadFrame reads exactly one frame.
//   - clean EOF before any header byte -> io.EOF (peer closed normally)
//   - EOF in the middle of header/body -> io.ErrUnexpectedEOF
//   - length 0 -> ErrEmptyFrame; length > MaxFrame -> ErrFrameTooLarge
func ReadFrame(r io.Reader) (typ byte, payload []byte, err error) {
	var hdr [headerLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		// ReadFull returns io.EOF only if zero bytes were read,
		// and io.ErrUnexpectedEOF for a partial header.
		return 0, nil, err
	}

	length := binary.BigEndian.Uint32(hdr[:])
	if length == 0 {
		return 0, nil, ErrEmptyFrame
	}
	if length > MaxFrame {
		return 0, nil, ErrFrameTooLarge
	}

	body := make([]byte, length) // safe: length is bounded above
	if _, err := io.ReadFull(r, body); err != nil {
		// A header was already read, so any EOF here is a truncated frame.
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return body[0], body[1:], nil
}

// TypeName returns a human-readable name for a frame type (for warnings/logs).
func TypeName(t byte) string {
	switch t {
	case TypeChatPlain:
		return "CHAT_PLAIN"
	case TypePubKey:
		return "PUBKEY"
	case TypeKeyInit:
		return "KEY_INIT"
	case TypeKeyResponse:
		return "KEY_RESPONSE"
	case TypeKeyTransport:
		return "KEY_TRANSPORT"
	case TypeChatSecure:
		return "CHAT_SECURE"
	case TypeAbort:
		return "ABORT"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02X)", t)
	}
}
