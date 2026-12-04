package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

func makePayload(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i)
	}
	return p
}

func TestRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 1000, MaxFrame - 1} {
		payload := makePayload(n)
		var buf bytes.Buffer
		if err := WriteFrame(&buf, TypeChatPlain, payload); err != nil {
			t.Fatalf("size %d: write: %v", n, err)
		}
		if buf.Len() != headerLen+1+n {
			t.Fatalf("size %d: encoded %d bytes, want %d", n, buf.Len(), headerLen+1+n)
		}
		typ, got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("size %d: read: %v", n, err)
		}
		if typ != TypeChatPlain || !bytes.Equal(got, payload) {
			t.Fatalf("size %d: round trip mismatch", n)
		}
	}
}

func TestWriteRejectsOversize(t *testing.T) {
	var buf bytes.Buffer
	err := WriteFrame(&buf, TypeChatPlain, make([]byte, MaxFrame)) // 1+MaxFrame > MaxFrame
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("got %v, want ErrFrameTooLarge", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("oversize frame wrote %d bytes, want 0", buf.Len())
	}
}

func header(length uint32) []byte {
	h := make([]byte, headerLen)
	binary.BigEndian.PutUint32(h, length)
	return h
}

func TestReadRejectsOversizeHeader(t *testing.T) {
	_, _, err := ReadFrame(bytes.NewReader(header(MaxFrame + 1)))
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("got %v, want ErrFrameTooLarge", err)
	}
}

func TestReadRejectsZeroLength(t *testing.T) {
	_, _, err := ReadFrame(bytes.NewReader(header(0)))
	if !errors.Is(err, ErrEmptyFrame) {
		t.Fatalf("got %v, want ErrEmptyFrame", err)
	}
}

func TestTruncatedBody(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, TypeChatPlain, makePayload(100)); err != nil {
		t.Fatal(err)
	}
	full := buf.Bytes()

	// body partly present
	_, _, err := ReadFrame(bytes.NewReader(full[:len(full)-3]))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("partial body: got %v, want io.ErrUnexpectedEOF", err)
	}
	// header only, body missing entirely
	_, _, err = ReadFrame(bytes.NewReader(full[:headerLen]))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("missing body: got %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestPartialHeader(t *testing.T) {
	_, _, err := ReadFrame(bytes.NewReader([]byte{0x00, 0x00}))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestEmptyReader(t *testing.T) {
	_, _, err := ReadFrame(bytes.NewReader(nil))
	if err != io.EOF {
		t.Fatalf("got %v, want io.EOF", err)
	}
}

// TCP may deliver a frame in arbitrary pieces; ReadFull must reassemble it.
func TestFragmentedReaders(t *testing.T) {
	wrappers := map[string]func(io.Reader) io.Reader{
		"OneByteReader": iotest.OneByteReader,
		"HalfReader":    iotest.HalfReader,
	}
	for name, wrap := range wrappers {
		var buf bytes.Buffer
		p1, p2 := makePayload(1000), []byte("hello")
		if err := WriteFrame(&buf, TypePubKey, p1); err != nil {
			t.Fatal(err)
		}
		if err := WriteFrame(&buf, TypeChatPlain, p2); err != nil {
			t.Fatal(err)
		}
		r := wrap(&buf)

		typ, got, err := ReadFrame(r)
		if err != nil || typ != TypePubKey || !bytes.Equal(got, p1) {
			t.Fatalf("%s frame 1: typ=%x err=%v", name, typ, err)
		}
		typ, got, err = ReadFrame(r)
		if err != nil || typ != TypeChatPlain || !bytes.Equal(got, p2) {
			t.Fatalf("%s frame 2: typ=%x err=%v", name, typ, err)
		}
		if _, _, err = ReadFrame(r); err != io.EOF {
			t.Fatalf("%s: after last frame got %v, want io.EOF", name, err)
		}
	}
}

type countingWriter struct {
	calls int
	bytes.Buffer
}

func (c *countingWriter) Write(p []byte) (int, error) {
	c.calls++
	return c.Buffer.Write(p)
}

func TestSingleWritePerFrame(t *testing.T) {
	var cw countingWriter
	if err := WriteFrame(&cw, TypeChatPlain, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if cw.calls != 1 {
		t.Fatalf("WriteFrame made %d Write calls, want 1", cw.calls)
	}
}

func TestTypeName(t *testing.T) {
	if TypeName(TypeKeyTransport) != "KEY_TRANSPORT" {
		t.Fatal("wrong name for KEY_TRANSPORT")
	}
	if TypeName(0x99) != "UNKNOWN(0x99)" {
		t.Fatalf("got %q", TypeName(0x99))
	}
}
