package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// ─── encodeSyncsafe / decodeSyncsafe ───

func TestEncodeSyncsafeZero(t *testing.T) {
	b := encodeSyncsafe(0)
	for _, v := range b {
		if v != 0 {
			t.Fatalf("encodeSyncsafe(0) = %v, want [0,0,0,0]", b)
		}
	}
}

func TestEncodeSyncsafeRoundTrip(t *testing.T) {
	sizes := []uint32{
		0,
		1,
		127,
		128,
		255,
		256,
		16383,
		16384,
		2097151,             // max value that fits in syncsafe 4 bytes
		0x0FFFFFFF,          // not technically valid ID3 size but encodable
	}
	for _, size := range sizes {
		encoded := encodeSyncsafe(size)
		if len(encoded) != 4 {
			t.Fatalf("encodeSyncsafe(%d) len=%d, want 4", size, len(encoded))
		}
		// ensure no byte has the high bit set
		for i, b := range encoded {
			if b&0x80 != 0 {
				t.Fatalf("encodeSyncsafe(%d) byte[%d]=0x%02X has high bit set", size, i, b)
			}
		}
		decoded := decodeSyncsafe(encoded)
		if decoded != size {
			t.Fatalf("round-trip failed: %d -> %v -> %d", size, encoded, decoded)
		}
	}
}

// ─── createCOMMData ───

func TestCreateCOMMData(t *testing.T) {
	text := "hello"
	data := createCOMMData(text)

	// encoding (1) + language (3) + "ID3Test\0" (8) + text
	expectedLen := 1 + 3 + 8 + len(text)
	if len(data) != expectedLen {
		t.Fatalf("createCOMMData len=%d, want %d", len(data), expectedLen)
	}

	// encoding byte
	if data[0] != 0x00 {
		t.Fatalf("encoding byte = 0x%02X, want 0x00", data[0])
	}

	// language
	lang := string(data[1:4])
	if lang != "eng" {
		t.Fatalf("language = %q, want %q", lang, "eng")
	}

	// short description
	desc := string(data[4:12])
	if desc != "ID3Test\x00" {
		t.Fatalf("short desc = %q, want %q", desc, "ID3Test\x00")
	}

	// text content
	gotText := string(data[12:])
	if gotText != text {
		t.Fatalf("text = %q, want %q", gotText, text)
	}
}

func TestCreateCOMMDataEmpty(t *testing.T) {
	data := createCOMMData("")
	if len(data) != 1+3+8 {
		t.Fatalf("empty COMM len=%d, want 12", len(data))
	}
}

// ─── createID3Tag ───

func TestCreateID3TagHeader(t *testing.T) {
	frames := []ID3Frame{
		{ID: "COMM", Data: createCOMMData("test")},
	}
	tag := createID3Tag(frames)

	if len(tag) < 10 {
		t.Fatalf("tag too short: %d bytes", len(tag))
	}

	// "ID3"
	if string(tag[0:3]) != "ID3" {
		t.Fatalf("header magic = %q, want %q", string(tag[0:3]), "ID3")
	}

	// version 2.3
	if tag[3] != 3 {
		t.Fatalf("major version = %d, want 3", tag[3])
	}
	if tag[4] != 0 {
		t.Fatalf("minor version = %d, want 0", tag[4])
	}
	if tag[5] != 0 {
		t.Fatalf("flags = %d, want 0", tag[5])
	}

	// syncsafe size must match body
	bodySize := decodeSyncsafe(tag[6:10])
	expectedBodySize := uint32(len(tag) - 10)
	if bodySize != expectedBodySize {
		t.Fatalf("syncsafe size = %d, want %d", bodySize, expectedBodySize)
	}
}

func TestCreateID3TagFrameLayout(t *testing.T) {
	text := "test_payload_123"
	data := createCOMMData(text)
	frames := []ID3Frame{
		{ID: "COMM", Data: data},
	}
	tag := createID3Tag(frames)

	// frame header starts at offset 10
	frameID := string(tag[10:14])
	if frameID != "COMM" {
		t.Fatalf("frame ID = %q, want %q", frameID, "COMM")
	}

	frameSize := binary.BigEndian.Uint32(tag[14:18])
	if frameSize != uint32(len(data)) {
		t.Fatalf("frame size = %d, want %d", frameSize, len(data))
	}

	// flags
	if tag[18] != 0 || tag[19] != 0 {
		t.Fatalf("frame flags = %02X%02X, want 0000", tag[18], tag[19])
	}

	// frame body starts at offset 20
	frameBody := tag[20:]
	if !bytes.Equal(frameBody, data) {
		t.Fatalf("frame body mismatch")
	}
}

func TestCreateID3TagSkipsBadFrames(t *testing.T) {
	frames := []ID3Frame{
		{ID: "AB", Data: []byte("short")},    // bad: 2 chars
		{ID: "ABCDEFGH", Data: []byte("long")}, // bad: 8 chars
		{ID: "GOOD", Data: []byte("ok")},       // good
	}
	tag := createID3Tag(frames)

	bodySize := decodeSyncsafe(tag[6:10])
	expectedBody := 10 + 3 // frame header (10) + data "ok" (2) ... wait
	// GOOD header = 10 bytes, data = 2 bytes
	expectedBody = 10 + len([]byte("ok"))
	if bodySize != uint32(expectedBody) {
		t.Fatalf("body size = %d, want %d (bad frames should be skipped)", bodySize, expectedBody)
	}

	frameID := string(tag[10:14])
	if frameID != "GOOD" {
		t.Fatalf("first valid frame ID = %q, want %q", frameID, "GOOD")
	}
}

func TestCreateID3TagCustomFrame(t *testing.T) {
	payload := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x41, 0x41, 0x41, 0x41}
	frames := []ID3Frame{
		{ID: "PAYL", Data: payload},
	}
	tag := createID3Tag(frames)

	frameID := string(tag[10:14])
	if frameID != "PAYL" {
		t.Fatalf("frame ID = %q, want %q", frameID, "PAYL")
	}

	frameSize := binary.BigEndian.Uint32(tag[14:18])
	if frameSize != uint32(len(payload)) {
		t.Fatalf("frame size = %d, want %d", frameSize, len(payload))
	}

	frameBody := tag[20:]
	if !bytes.Equal(frameBody, payload) {
		t.Fatalf("frame body mismatch")
	}
}

// ─── getAudioData ───

func TestGetAudioDataNoID3(t *testing.T) {
	// plain MP3 frame (starts with 0xFF 0xFB)
	mp3 := []byte{0xFF, 0xFB, 0x90, 0x44, 0x00}
	audio := getAudioData(mp3)
	if !bytes.Equal(audio, mp3) {
		t.Fatalf("non-ID3 input should be returned as-is")
	}
}

func TestGetAudioDataWithID3(t *testing.T) {
	frames := []ID3Frame{
		{ID: "COMM", Data: createCOMMData("test")},
	}
	tag := createID3Tag(frames)
	audio := []byte{0xFF, 0xFB, 0x90, 0x44}

	// combine tag + audio
	full := append(tag, audio...)

	extracted := getAudioData(full)
	if !bytes.Equal(extracted, audio) {
		t.Fatalf("extracted audio doesn't match original")
	}
}

func TestGetAudioDataTooShort(t *testing.T) {
	short := []byte("ID3\x03\x00\x00\x00")
	audio := getAudioData(short)
	// less than 10 bytes -> return as-is
	if !bytes.Equal(audio, short) {
		t.Fatalf("short input should be returned as-is")
	}
}

func TestGetAudioDataCorruptSize(t *testing.T) {
	// tag header claims huge body size but file is small
	header := make([]byte, 10)
	copy(header[0:3], "ID3")
	header[3] = 3
	header[4] = 0
	// size says 0x7F 7F 7F 7F = huge
	header[6] = 0x7F
	header[7] = 0x7F
	header[8] = 0x7F
	header[9] = 0x7F

	audio := getAudioData(header)
	// should not panic; returns empty (tagEnd == len(input) which is 10)
	if audio == nil {
		t.Fatalf("nil returned for corrupt size")
	}
}

// ─── Integration: full inject → parse cycle ───

func TestInjectAndParseCycle(t *testing.T) {
	payload := "INTEGRATION_TEST_STRING"
	commData := createCOMMData(payload)
	frames := []ID3Frame{
		{ID: "COMM", Data: commData},
	}
	tag := createID3Tag(frames)

	// verify tag is valid ID3
	if string(tag[0:3]) != "ID3" {
		t.Fatalf("not ID3")
	}

	// strip tag and get audio back
	dummyAudio := []byte{0xFF, 0xFB, 0x00, 0x00}
	full := append(tag, dummyAudio...)

	extracted := getAudioData(full)
	if !bytes.Equal(extracted, dummyAudio) {
		t.Fatalf("audio extraction failed after inject cycle")
	}

	// verify we can re-read the tag size
	bodySize := decodeSyncsafe(tag[6:10])
	tagPlusHeader := 10 + int(bodySize)
	if tagPlusHeader != len(tag) {
		t.Fatalf("tag size mismatch: header says %d bytes, actual %d", tagPlusHeader, len(tag))
	}
}
