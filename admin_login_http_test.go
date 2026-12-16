package main

// Console login over a real socket, the way a browser (and the
// proxies/tunnel ingresses some deployments sit behind) actually
// sends it. Regression: on some deployments the password POST came
// back as the app 400 page -- the head/body parser rejected framing
// restatements legitimate intermediaries produce (identical
// duplicate Host/Content-Length, a Content-Length riding along
// with chunked encoding, a comma-joined length). Those now log in;
// genuinely ambiguous framing (conflicting repeats, a non-chunked
// transfer encoding) stays 400.

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func adminRawServe(t *testing.T, s *runtimeState) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveFrontend(c, nil, c.RemoteAddr().String())
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func adminReadResp(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	var sb strings.Builder
	for {
		line, err := br.ReadString('\n')
		sb.WriteString(line)
		if err != nil || line == "\r\n" {
			break
		}
	}
	cl := 0
	for _, l := range strings.Split(sb.String(), "\r\n") {
		if strings.HasPrefix(strings.ToLower(l), "content-length:") {
			fmt.Sscanf(strings.TrimSpace(l[len("content-length:"):]), "%d", &cl)
		}
	}
	if cl > 0 {
		body := make([]byte, cl)
		if _, err := io.ReadFull(br, body); err != nil {
			t.Fatalf("read body: %v", err)
		}
		sb.Write(body)
	}
	return sb.String()
}

func TestAdminLoginOverHTTP(t *testing.T) {
	s := adminTestState(t)
	secret := s.adminSecretPath()
	addr, cleanup := adminRawServe(t, s)
	defer cleanup()
	pw := "password=" + url.QueryEscape(adminDefaultPassword)
	browser := "Host: example.test:5035\r\n" +
		"User-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/130 Mobile Safari/537.36\r\n" +
		"Accept: text/html,application/xhtml+xml\r\n" +
		"Accept-Language: zh-CN,zh;q=0.9\r\n" +
		"Accept-Encoding: gzip, deflate\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"Origin: http://example.test:5035\r\n" +
		"Referer: http://example.test:5035" + secret + "/login\r\n" +
		"Upgrade-Insecure-Requests: 1\r\n" +
		"Sec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\n" +
		"Sec-Fetch-Site: same-origin\r\nSec-Fetch-User: ?1\r\n" +
		"Connection: keep-alive\r\n"
	chunked := fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(pw), pw)

	cases := []struct {
		name string
		req  string
		want string // status substring
	}{
		{"browser", "POST " + secret + "/login HTTP/1.1\r\n" + browser +
			fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(pw), pw), " 303 "},
		{"duplicate host identical", "POST " + secret + "/login HTTP/1.1\r\n" + browser +
			"Host: example.test:5035\r\n" +
			fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(pw), pw), " 303 "},
		{"duplicate content-length identical", "POST " + secret + "/login HTTP/1.1\r\n" + browser +
			fmt.Sprintf("Content-Length: %d\r\nContent-Length: %d\r\n\r\n%s", len(pw), len(pw), pw), " 303 "},
		{"comma content-length identical", "POST " + secret + "/login HTTP/1.1\r\n" + browser +
			fmt.Sprintf("Content-Length: %d, %d\r\n\r\n%s", len(pw), len(pw), pw), " 303 "},
		{"chunked with content-length", "POST " + secret + "/login HTTP/1.1\r\n" + browser +
			fmt.Sprintf("Content-Length: %d\r\nTransfer-Encoding: chunked\r\n\r\n%s", len(pw), chunked), " 303 "},
		{"chunked only", "POST " + secret + "/login HTTP/1.1\r\n" + browser +
			"Transfer-Encoding: chunked\r\n\r\n" + chunked, " 303 "},
		{"duplicate host conflicting", "POST " + secret + "/login HTTP/1.1\r\n" + browser +
			"Host: other.test\r\n" +
			fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(pw), pw), " 400 "},
		{"duplicate content-length conflicting", "POST " + secret + "/login HTTP/1.1\r\n" + browser +
			fmt.Sprintf("Content-Length: %d\r\nContent-Length: %d\r\n\r\n%s", len(pw), len(pw)+1, pw), " 400 "},
		{"comma content-length conflicting", "POST " + secret + "/login HTTP/1.1\r\n" + browser +
			fmt.Sprintf("Content-Length: %d, %d\r\n\r\n%s", len(pw), len(pw)+1, pw), " 400 "},
		{"transfer-encoding gzip", "POST " + secret + "/login HTTP/1.1\r\n" + browser +
			fmt.Sprintf("Transfer-Encoding: gzip, chunked\r\n\r\n%s", chunked), " 400 "},
	}
	for _, tc := range cases {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(conn, tc.req)
		br := bufio.NewReader(conn)
		resp := adminReadResp(t, br)
		if !strings.Contains(statusLine(resp), tc.want) {
			t.Errorf("%s: login = %q, want %s", tc.name, statusLine(resp), tc.want)
			conn.Close()
			continue
		}
		if tc.want == " 303 " {
			// Follow the redirect on the same keep-alive connection,
			// with the session cookie restated as a second Cookie
			// header the way some proxies send it.
			cookie := adminCookieFrom(t, resp)
			fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: example.test:5035\r\n"+
				"Cookie: pilot=ace\r\nCookie: %s\r\nConnection: keep-alive\r\n\r\n",
				secret, cookie)
			resp2 := adminReadResp(t, br)
			if !strings.Contains(statusLine(resp2), " 200 ") ||
				!strings.Contains(resp2, consoleTitle) {
				t.Errorf("%s: follow GET = %q, want settings page", tc.name, statusLine(resp2))
			}
		}
		conn.Close()
	}
}
