// Run in a guest with the target VPN enabled. A persistent TLS connection and
// an independent control request share no connection pool. Each four-second
// attempt is logged before a fresh socket can be opened. No automatic retry.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const deadline = 4 * time.Second

type target struct {
	tag, host, url, addr   string
	status, size, interval int
}

var mainT = target{"bulk", "speed.cloudflare.com", "/__down?bytes=32768", "", 200, 32768, 2}
var witness = target{"check", "www.gstatic.com", "/generate_204", "", 204, 0, 12}

// Both lanes append complete rows to the same redacted log.
var mu sync.Mutex

func reason(e error) string {
	var ne net.Error
	if errors.As(e, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.Is(e, io.EOF) {
		return "eof"
	}
	if errors.Is(e, io.ErrUnexpectedEOF) {
		return "short_read"
	}
	if errors.Is(e, syscall.ECONNRESET) {
		return "reset"
	}
	if errors.Is(e, syscall.ECONNABORTED) {
		return "aborted"
	}
	a := e.Error()
	for _, k := range []string{"certificate", "permission", "refused", "network is unreachable", "broken pipe", "no such host", "forcibly closed", "closed by the remote host", "forcibly terminated", "no route to host", "WSAECONNRESET", "wsarecv", "protocol error"} {
		if strings.Contains(a, k) {
			return strings.ReplaceAll(k, " ", "_")
		}
	}
	return "transport_error"
}

type flow struct {
	sock     *tls.Conn
	r        *bufio.Reader
	id, port int
}

func (f *flow) close() {
	if f.sock != nil {
		f.sock.NetConn().Close()
		f.sock = nil
	}
}

func validBody(b []byte, size int) bool {
	return len(b) == size && (len(b) == 0 || bytes.Equal(b, bytes.Repeat(b[:1], len(b))))
}

func (f *flow) one(t target, st time.Time) (string, int, int) {
	max := st.Add(deadline)
	if f.sock == nil {
		f.id++
		f.port = 0
		addr := t.host
		if t.addr != "" {
			addr = t.addr
		}
		c, e := (&net.Dialer{Deadline: max}).Dial("tcp4", net.JoinHostPort(addr, "443"))
		if e != nil {
			return "dial_" + reason(e), 0, 0
		}
		f.port = c.LocalAddr().(*net.TCPAddr).Port
		c.SetDeadline(max)
		f.sock = tls.Client(c, &tls.Config{ServerName: t.host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
		if e = f.sock.Handshake(); e != nil {
			return "tls_" + reason(e), 0, 0
		}
		f.r = bufio.NewReader(f.sock)
	}
	f.sock.SetDeadline(max)
	_, e := fmt.Fprintf(f.sock, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Orbsi-QA/1\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n", t.url, t.host)
	if e != nil {
		return "write_" + reason(e), 0, 0
	}
	res, e := http.ReadResponse(f.r, &http.Request{Method: "GET"})
	if e != nil {
		return "headers_" + reason(e), 0, 0
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	if e != nil {
		return "read_" + reason(e), len(b), res.StatusCode
	}
	if res.StatusCode != t.status {
		return "http_" + strconv.Itoa(res.StatusCode), len(b), res.StatusCode
	}
	if !validBody(b, t.size) {
		return "mismatch", len(b), res.StatusCode
	}
	if res.Close {
		return "ok_close", len(b), res.StatusCode
	}
	return "ok", len(b), res.StatusCode
}

func run(t target, end time.Time, out *os.File) bool {
	passed := true
	var f flow
	defer f.close()
	for i := 1; time.Now().Before(end); i++ {
		st := time.Now()
		status, n, code := f.one(t, st)
		elapsed := time.Since(st).Milliseconds()
		mu.Lock()
		_, writeErr := fmt.Fprintf(out, "%d,%s,%d,%d,%d,%d,%s,%d,%d\n", st.UnixMilli(), t.tag, i, f.id, f.port, elapsed, status, code, n)
		mu.Unlock()
		if writeErr != nil {
			return false
		}
		// An orderly close isn't a bad response, but the primary socket
		// cannot be described as uninterrupted if another was needed.
		if !(status == "ok" || status == "ok_close") || (t.tag == "bulk" && f.id != 1) {
			passed = false
		}
		if status != "ok" || t.tag == "check" {
			f.close()
		}
		if status == "http_429" || status == "http_403" {
			return false
		}
		next := st.Add(time.Duration(t.interval) * time.Second)
		if next.After(end) {
			next = end
		}
		time.Sleep(time.Until(next))
	}
	return passed && f.id > 0
}

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "pair" || os.Args[1] == "duel") {
		os.Exit(paired(os.Args[2:], os.Args[1] == "duel"))
	}
	if len(os.Args) != 4 && len(os.Args) != 6 || os.Args[1] != "run" {
		fmt.Fprintln(os.Stderr, "usage: stream run SECONDS OUTPUT.csv [BULK_IP CHECK_IP]")
		os.Exit(1)
	}
	sec, err := strconv.Atoi(os.Args[2])
	if err != nil || sec < 1 || sec > 3600 {
		fmt.Fprintln(os.Stderr, "choose 1 to 3600 seconds")
		os.Exit(1)
	}
	path := os.Args[3]
	if len(os.Args) == 6 {
		if net.ParseIP(os.Args[4]) == nil || net.ParseIP(os.Args[5]) == nil {
			os.Exit(1)
		}
		mainT.addr = os.Args[4]
		witness.addr = os.Args[5]
	}
	out, e := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		os.Exit(20)
	}
	fmt.Fprintln(out, "unix_ms,lane,attempt,connection,source_port,elapsed_ms,status,http,bytes")
	end := time.Now().Add(time.Duration(sec) * time.Second)
	done := make(chan bool, 2)
	for _, t := range []target{mainT, witness} {
		go func(t target) { done <- run(t, end, out) }(t)
	}
	first, second := <-done, <-done
	if err := out.Close(); err != nil {
		os.Exit(20)
	}
	if !first || !second {
		os.Exit(10)
	}
}
