package main

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestMalformedHead(t *testing.T) {
	bad := []string{
		"GET /about\r\nHost: x\r\n\r\n",
		"HELLO WORLD\r\n\r\n",
		"GET / HTTP/2.0\r\nHost: x\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nBadHeaderLine\r\n\r\n",
		"GET /%zz HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
		"GET  / HTTP/1.1\r\nHost: x\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n",
	}
	for _, h := range bad {
		if !malformedHead([]byte(h)) {
			t.Errorf("want malformed: %q", h)
		}
	}
	good := []string{
		"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
		"POST /api/join HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}",
		"FOO /x HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n",
	}
	for _, h := range good {
		if malformedHead([]byte(h)) {
			t.Errorf("want well-formed: %q", h)
		}
	}
}

func TestBlobNonceHeadsDifferAndLegacyReads(t *testing.T) {
	plain := []byte(`{"hello":"world","n":42}`)
	a := encodeBlob(plain)
	b := encodeBlob(plain)
	da, _ := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(a)), ""))
	db, _ := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b)), ""))
	if bytes.Equal(da[:8], db[:8]) {
		t.Fatal("nonce heads identical across writes")
	}
	for _, enc := range [][]byte{a, b} {
		got, err := decodeBlob(enc)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("roundtrip: %v %q", err, got)
		}
	}
	// Legacy fixed-keystream format still decodes.
	ks := blobKeystream(len(plain))
	enc := make([]byte, len(plain))
	for i := range plain {
		enc[i] = plain[i] ^ ks[i]
	}
	legacy := []byte(base64.StdEncoding.EncodeToString(enc))
	got, err := decodeBlob(legacy)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("legacy: %v %q", err, got)
	}
}

func TestStatusNoInternalCodename(t *testing.T) {
	e := &engine{st: &state{VariantSalt: "testsalt"}}
	p := e.statusPayload()
	game, _ := p["game"].(string)
	if strings.Contains(game, "-arena") || game == "" {
		t.Fatalf("game codename leaks: %q", game)
	}
	if up, _ := p["uptime_s"].(int); up%60 != 0 {
		t.Fatalf("uptime not coarsened: %d", up)
	}
}
