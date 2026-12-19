package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAllowlist(t *testing.T) {
	a, err := parseAllowlist("# engines\nwww.bing.com\n  search.brave.com  # brave\n*.wikipedia.org\n\n")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"www.bing.com":           true,
		"search.brave.com":       true,
		"en.wikipedia.org":       true,
		"zh-yue.wikipedia.org":   true,
		"wikipedia.org":          false,
		"a.b.wikipedia.org":      false,
		"bing.com":               false,
		"www.bing.com.":          false,
		"WWW.BING.COM":           false,
		"www.bing.com.other.org": false,
		"prefixwww.bing.com":     false,
		"":                       false,
	} {
		if got := a.allows(host); got != want {
			t.Errorf("allows(%q) = %v", host, got)
		}
	}
	for _, bad := range []string{"", "# nothing\n", "Bing.com\n", "*.org\n", "**.wikipedia.org\n", "www.bing.com:443\n",
		"1.2.3.4\n", "-a.example.org\n", "*.\n", "a..b\n", "localhost\n"} {
		if _, err := parseAllowlist(bad); err == nil {
			t.Errorf("allowlist %q accepted", bad)
		}
	}
}

func TestShippedAllowlist(t *testing.T) {
	raw, err := os.ReadFile("../../egress-hosts")
	if err != nil {
		t.Fatal(err)
	}
	a, err := parseAllowlist(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"html.duckduckgo.com", "search.brave.com", "www.bing.com"} {
		if !a.allows(host) {
			t.Errorf("the shipped allowlist refuses %s", host)
		}
	}
}

func TestPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "142.250.1.1": true, "10.1.2.3": false, "100.64.0.1": false, "127.0.0.1": false,
		"169.254.169.254": false, "172.16.0.1": false, "172.31.255.255": false, "172.32.0.1": true, "192.168.1.1": false,
		"192.0.0.8": false, "192.0.2.1": false, "198.18.0.1": false, "198.51.100.1": false, "203.0.113.1": false,
		"224.0.0.1": false, "255.255.255.255": false, "0.0.0.0": false, "::1": false, "2001:4860::8888": false,
		"::ffff:10.0.0.1": false, "::ffff:8.8.8.8": true,
	} {
		if got := public(netip.MustParseAddr(addr)); got != want {
			t.Errorf("public(%s) = %v", addr, got)
		}
	}
}

func TestTarget(t *testing.T) {
	for authority, want := range map[string]string{
		"www.bing.com:443": "www.bing.com", "WWW.Bing.com:443": "www.bing.com", "www.bing.com:80": "",
		"www.bing.com": "", "1.2.3.4:443": "", "[::1]:443": "", "www.bing.com:0443": "", ":443": "",
	} {
		got, ok := target(authority)
		if (want == "") == ok || got != want && ok {
			t.Errorf("target(%q) = %q, %v", authority, got, ok)
		}
	}
}

// harness runs a filter whose "internet" is a local echo server: every allowed name resolves to
// the addresses set in names, and every dial goes to the echo server whatever the address.
type harness struct {
	addr     string
	dialed   []string
	resolved []string
	mu       sync.Mutex
	logs     []string
}

func start(t *testing.T, names map[string][]string) *harness {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	allow, err := parseAllowlist("www.bing.com\n*.wikipedia.org\nprivate.example.org\n")
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{}
	f := &filter{
		allow: allow,
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			h.mu.Lock()
			h.resolved = append(h.resolved, host)
			h.mu.Unlock()
			addrs, ok := names[host]
			if !ok {
				return nil, errors.New("no such host")
			}
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		},
		dial: func(ctx context.Context, addr string) (net.Conn, error) {
			h.mu.Lock()
			h.dialed = append(h.dialed, addr)
			h.mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, "tcp", echo.Addr().String())
		},
		dialTimeout: 2 * time.Second,
		idle:        2 * time.Second,
		slots:       make(chan struct{}, 4),
		logf: func(format string, args ...any) {
			h.mu.Lock()
			h.logs = append(h.logs, format)
			h.mu.Unlock()
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = f.run(ln) }()
	h.addr = ln.Addr().String()
	return h
}

// connect sends head and returns the status line and the connection.
func connect(t *testing.T, h *harness, head string) (string, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, head); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	line, _ := br.ReadString('\n')
	for {
		l, err := br.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	return strings.TrimRight(line, "\r\n"), c, br
}

func TestTunnel(t *testing.T) {
	h := start(t, map[string][]string{"en.wikipedia.org": {"10.0.0.5", "203.0.113.9", "8.8.4.4"}})
	status, c, br := connect(t, h, "CONNECT en.wikipedia.org:443 HTTP/1.1\r\nHost: en.wikipedia.org:443\r\n\r\n")
	if status != "HTTP/1.1 200 Connection established" {
		t.Fatalf("status %q", status)
	}
	if _, err := io.WriteString(c, "hello"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("tunnel %q %v", buf, err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.dialed) != 1 || h.dialed[0] != "8.8.4.4:443" {
		t.Errorf("dialed %v (only the public address, on 443)", h.dialed)
	}
}

func TestRefusals(t *testing.T) {
	h := start(t, map[string][]string{"www.bing.com": {"8.8.8.8"}, "private.example.org": {"10.0.0.1", "169.254.169.254"}})
	for head, want := range map[string]string{
		"CONNECT other.example.org:443 HTTP/1.1\r\n\r\n":                                              "HTTP/1.1 403 Forbidden",
		"CONNECT www.bing.com:80 HTTP/1.1\r\n\r\n":                                                    "HTTP/1.1 403 Forbidden",
		"CONNECT 8.8.8.8:443 HTTP/1.1\r\n\r\n":                                                        "HTTP/1.1 403 Forbidden",
		"CONNECT wikipedia.org:443 HTTP/1.1\r\n\r\n":                                                  "HTTP/1.1 403 Forbidden",
		"GET http://www.bing.com/ HTTP/1.1\r\n\r\n":                                                   "HTTP/1.1 405 Method Not Allowed",
		"CONNECT www.bing.com:443\r\n\r\n":                                                            "HTTP/1.1 400 Bad Request",
		"CONNECT private.example.org:443 HTTP/1.1\r\n\r\n":                                            "HTTP/1.1 502 Bad Gateway",
		"CONNECT en.wikipedia.org:443 HTTP/1.1\r\n\r\n":                                               "HTTP/1.1 502 Bad Gateway",
		"CONNECT www.bing.com:443 HTTP/1.1\r\n\r\n\x16\x03\x01":                                       "HTTP/1.1 400 Bad Request",
		"CONNECT www.bing.com:443 HTTP/1.1\r\nX: " + strings.Repeat("a", maxHeaderBytes) + "\r\n\r\n": "HTTP/1.1 400 Bad Request",
	} {
		status, _, _ := connect(t, h, head)
		if status != want {
			t.Errorf("%.60q: %q, want %q", head, status, want)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.dialed) != 0 {
		t.Errorf("a refused request was dialed: %v", h.dialed)
	}
	for _, name := range h.resolved {
		if name != "private.example.org" && name != "en.wikipedia.org" {
			t.Errorf("a name the allowlist refuses was resolved: %s", name)
		}
	}
}

func TestSlots(t *testing.T) {
	h := start(t, map[string][]string{"www.bing.com": {"8.8.8.8"}})
	var held []net.Conn
	for i := 0; i < 4; i++ {
		status, c, _ := connect(t, h, "CONNECT www.bing.com:443 HTTP/1.1\r\n\r\n")
		if status != "HTTP/1.1 200 Connection established" {
			t.Fatalf("tunnel %d: %q", i, status)
		}
		held = append(held, c)
	}
	if status, _, _ := connect(t, h, "CONNECT www.bing.com:443 HTTP/1.1\r\n\r\n"); status != "HTTP/1.1 503 Service Unavailable" {
		t.Errorf("fifth tunnel: %q", status)
	}
	for _, c := range held {
		c.Close()
	}
}

func TestIdleTunnelCloses(t *testing.T) {
	h := start(t, map[string][]string{"www.bing.com": {"8.8.8.8"}})
	status, c, br := connect(t, h, "CONNECT www.bing.com:443 HTTP/1.1\r\n\r\n")
	if status != "HTTP/1.1 200 Connection established" {
		t.Fatal(status)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the idle tunnel was not closed by the filter: %v", err)
	}
}
