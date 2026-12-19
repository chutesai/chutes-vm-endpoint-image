// Command egress-filter is the search VM's only way out: an HTTP CONNECT proxy on the loopback
// that opens a tunnel only to a host named on its allowlist, only on port 443, and only to a
// public IPv4 address that host resolves to. SearXNG sends every request through it; TLS runs
// end to end between SearXNG and the search engine, so the filter sees host names, never content.
//
// The image's firewall (nftables) lets this program's user, and nothing else in the VM, open TCP
// connections to port 443 of public addresses and send DNS queries to the metadata server's
// resolver. The allowlist is a file of the measured root: one DNS name per line, or "*.<name>"
// for exactly one more label (so "*.wikipedia.org" admits "en.wikipedia.org", not
// "wikipedia.org" or "a.b.wikipedia.org"); "#" starts a comment.
//
// It logs a refused host name (only engine hosts reach it: SearXNG fetches nothing else) and
// nothing about any tunnel's content.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const maxHeaderBytes = 8 << 10

var labelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// allowlist holds exact names and one-label wildcard suffixes.
type allowlist struct {
	exact    map[string]bool
	wildcard map[string]bool // "wikipedia.org" for "*.wikipedia.org"
}

// validName is a lower-case DNS name of at least two labels, without a trailing dot, whose last
// label is not all digits (so never an IPv4 address).
func validName(name string) bool {
	labels := strings.Split(name, ".")
	if len(name) > 253 || len(labels) < 2 || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false
	}
	for _, label := range labels {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func parseAllowlist(text string) (*allowlist, error) {
	a := &allowlist{exact: map[string]bool{}, wildcard: map[string]bool{}}
	for i, line := range strings.Split(text, "\n") {
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "*."); ok {
			if !validName(rest) {
				return nil, fmt.Errorf("allowlist line %d: %q is not *.<DNS name>", i+1, line)
			}
			a.wildcard[rest] = true
			continue
		}
		if !validName(line) {
			return nil, fmt.Errorf("allowlist line %d: %q is not a lower-case DNS name", i+1, line)
		}
		a.exact[line] = true
	}
	if len(a.exact)+len(a.wildcard) == 0 {
		return nil, errors.New("the allowlist names no host")
	}
	return a, nil
}

func (a *allowlist) allows(host string) bool {
	if !validName(host) {
		return false
	}
	if a.exact[host] {
		return true
	}
	_, parent, _ := strings.Cut(host, ".")
	return a.wildcard[parent]
}

// public is an IPv4 address that is globally routable: not private, shared, loopback,
// link-local, multicast, reserved, documentation or benchmarking space.
func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// target parses a CONNECT request's authority: "<name>:443" with name a DNS name, lower-cased
// (never an address: validName refuses an IPv4 literal, and an IPv6 literal has more colons).
func target(authority string) (string, bool) {
	host, port, ok := strings.Cut(authority, ":")
	if !ok || port != "443" {
		return "", false
	}
	host = strings.ToLower(host)
	return host, validName(host)
}

type filter struct {
	allow       *allowlist
	resolve     func(ctx context.Context, host string) ([]netip.Addr, error)
	dial        func(ctx context.Context, addr string) (net.Conn, error)
	dialTimeout time.Duration
	idle        time.Duration
	slots       chan struct{}
	logf        func(format string, args ...any)
}

func newResolver(server string) func(ctx context.Context, host string) ([]netip.Addr, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, server)
	}}
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		return r.LookupNetIP(ctx, "ip4", host)
	}
}

func reply(conn net.Conn, status string) {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

// readConnect reads the request head from conn (at most maxHeaderBytes) and returns the
// authority of a CONNECT request, or the status to refuse it with. A client that sent tunnel
// bytes before the 200 (a CONNECT client never does) is refused, so nothing read here is lost.
func readConnect(conn io.Reader) (string, string) {
	tp := bufio.NewReaderSize(io.LimitReader(conn, maxHeaderBytes), 4096)
	line, err := tp.ReadString('\n')
	if err != nil {
		return "", "400 Bad Request"
	}
	parts := strings.Split(strings.TrimRight(line, "\r\n"), " ")
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return "", "400 Bad Request"
	}
	for {
		h, err := tp.ReadString('\n')
		if err != nil {
			return "", "400 Bad Request"
		}
		if h == "\r\n" || h == "\n" {
			break
		}
	}
	if tp.Buffered() > 0 {
		return "", "400 Bad Request"
	}
	if parts[0] != "CONNECT" {
		return "", "405 Method Not Allowed"
	}
	return parts[1], ""
}

func (f *filter) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	authority, refused := readConnect(conn)
	if refused != "" {
		reply(conn, refused)
		return
	}
	host, ok := target(authority)
	if !ok || !f.allow.allows(host) {
		f.logf("refused %q", truncate(authority, 300))
		reply(conn, "403 Forbidden")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), f.dialTimeout)
	upstream, err := f.open(ctx, host)
	cancel()
	if err != nil {
		f.logf("no connection to %s: %v", host, err)
		reply(conn, "502 Bad Gateway")
		return
	}
	defer upstream.Close()
	_ = conn.SetDeadline(time.Time{})
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	f.splice(conn, upstream)
}

// open resolves host and connects to its first public address that answers.
func (f *filter) open(ctx context.Context, host string) (net.Conn, error) {
	addrs, err := f.resolve(ctx, host)
	if err != nil {
		return nil, errors.New("no address")
	}
	var last error = errors.New("no public address")
	tried := 0
	for _, ip := range addrs {
		if !public(ip) {
			continue
		}
		if tried == 3 {
			break
		}
		tried++
		c, err := f.dial(ctx, netip.AddrPortFrom(ip.Unmap(), 443).String())
		if err == nil {
			return c, nil
		}
		last = errors.New("connect failed")
	}
	return nil, last
}

// splice copies both ways until either side ends or is idle for f.idle.
func (f *filter) splice(a, b net.Conn) {
	var once sync.Once
	done := func() { once.Do(func() { a.Close(); b.Close() }) }
	copyIdle := func(dst, src net.Conn) {
		defer done()
		buf := make([]byte, 32<<10)
		for {
			_ = src.SetReadDeadline(time.Now().Add(f.idle))
			n, err := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(f.idle))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); copyIdle(b, a) }()
	go func() { defer wg.Done(); copyIdle(a, b) }()
	wg.Wait()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (f *filter) run(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case f.slots <- struct{}{}:
			go func() {
				defer func() { <-f.slots }()
				f.serve(conn)
			}()
		default:
			reply(conn, "503 Service Unavailable")
			conn.Close()
		}
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:3128", "loopback address SearXNG uses as its proxy")
	hosts := flag.String("hosts", "/etc/chutes-egress/hosts", "the allowlist")
	resolver := flag.String("resolver", "169.254.169.254:53", "the DNS server (the metadata server's resolver)")
	maxConns := flag.Int("max-conns", 256, "tunnels at once")
	idle := flag.Duration("idle", 90*time.Second, "a tunnel idle this long is closed")
	flag.Parse()
	raw, err := os.ReadFile(*hosts)
	if err != nil {
		log.Fatalf("allowlist: %v", err)
	}
	allow, err := parseAllowlist(string(raw))
	if err != nil {
		log.Fatal(err)
	}
	if ap, err := netip.ParseAddrPort(*listen); err != nil || !ap.Addr().IsLoopback() {
		log.Fatal("--listen must be a loopback address and port")
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	f := &filter{
		allow:       allow,
		resolve:     newResolver(*resolver),
		dial:        func(ctx context.Context, addr string) (net.Conn, error) { return dialer.DialContext(ctx, "tcp4", addr) },
		dialTimeout: 8 * time.Second,
		idle:        *idle,
		slots:       make(chan struct{}, *maxConns),
		logf:        log.Printf,
	}
	log.Printf("egress-filter on %s: %d hosts, %d wildcard suffixes, DNS %s", *listen, len(allow.exact), len(allow.wildcard), *resolver)
	log.Fatal(f.run(ln))
}
