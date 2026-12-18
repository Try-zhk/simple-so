package main

import "testing"

func TestMalformedHeadRound8(t *testing.T) {
	bad := []string{
		"GET /% HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /about% HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /%2 HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nX-Test: a\x7fb\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nExpect: banana\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: identity\r\n\r\n",
	}
	for _, h := range bad {
		if !malformedHead([]byte(h)) {
			t.Errorf("want malformed: %q", h)
		}
	}
	good := []string{
		"GET /%61bout HTTP/1.1\r\nHost: x\r\n\r\n",
		"POST /api/join HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n",
	}
	for _, h := range good {
		if malformedHead([]byte(h)) {
			t.Errorf("want well-formed: %q", h)
		}
	}
}
