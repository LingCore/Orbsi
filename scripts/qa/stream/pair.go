package main

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

// Use the same Host, TLS name and initial numeric address in each guest.
// Additional inputs are test-only SOCKS listeners on loopback, pinned to
// specific outbounds. No stored profile, controller token or DNS is required here.
type pairedLane struct {
	name string
	port int
}

var lanes = []pairedLane{{"tun", 0}, {"same", 38681}, {"other", 38682}, {"sibling", 38683}, {"direct", 38684}}

// In duel mode both cores receive the exact same SOCKS address type and bytes.
// The direct control always uses the previously resolved IPv4 address.
var coreLanes = []pairedLane{{"mihomo", 38681}, {"xray", 38685}, {"direct", 0}}

func socksConnect(c net.Conn, ip net.IP, byName bool) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:2]); err != nil {
		return err
	}
	if h[0] != 5 || h[1] != 0 {
		return fmt.Errorf("SOCKS greeting failed")
	}
	var req []byte
	if byName {
		req = append([]byte{5, 1, 0, 3, byte(len(witness.host))}, witness.host...)
	} else {
		req = append([]byte{5, 1, 0, 1}, ip.To4()...)
	}
	req = binary.BigEndian.AppendUint16(req, 443)
	if _, err := c.Write(req); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return err
	}
	if h[0] != 5 || h[1] != 0 {
		return fmt.Errorf("SOCKS connection refused")
	}
	size := 0
	switch h[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if _, err := io.ReadFull(c, h[:1]); err != nil {
			return err
		}
		size = int(h[0])
	default:
		return fmt.Errorf("SOCKS address type invalid")
	}
	_, err := io.CopyN(io.Discard, c, int64(size+2))
	return err
}

type firstRead struct {
	net.Conn
	first time.Time
}

func (f *firstRead) Read(b []byte) (int, error) {
	n, e := f.Conn.Read(b)
	if n > 0 && f.first.IsZero() {
		f.first = time.Now()
	}
	return n, e
}

// All milestone timestamps are elapsed microseconds from this attempt's start.
// A missing milestone stays -1. Even a failed attempt retains its earlier timings.
type timings struct {
	port                                                int
	tcp, socks, peer, tlsDone, sent, first, head, total int64
	code                                                int
	status                                              string
}

func measure(lane pairedLane, ip net.IP, byName bool, st time.Time) (m timings) {
	m.tcp, m.socks, m.peer, m.tlsDone, m.sent, m.first, m.head = -1, -1, -1, -1, -1, -1, -1
	elapsed := func() int64 { return time.Since(st).Microseconds() }
	defer func() { m.total = elapsed() }()
	end := st.Add(deadline)
	addr := net.JoinHostPort(ip.String(), "443")
	if lane.port > 0 {
		addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(lane.port))
	}
	c, e := (&net.Dialer{Deadline: end}).Dial("tcp4", addr)
	if e != nil {
		m.status = "dial_" + reason(e)
		return
	}
	defer c.Close()
	m.tcp = elapsed()
	m.port = c.LocalAddr().(*net.TCPAddr).Port
	if e = c.SetDeadline(end); e != nil {
		m.status = "deadline_error"
		return
	}
	if lane.port > 0 {
		if e = socksConnect(c, ip, byName); e != nil {
			m.status = "socks_" + reason(e)
			return
		}
	}
	m.socks = elapsed()
	wire := &firstRead{Conn: c}
	secure := tls.Client(wire, &tls.Config{ServerName: witness.host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	e = secure.Handshake()
	if !wire.first.IsZero() {
		m.peer = wire.first.Sub(st).Microseconds()
	}
	if e != nil {
		m.status = "tls_" + reason(e)
		return
	}
	m.tlsDone = elapsed()
	_, e = fmt.Fprintf(secure, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Orbsi-QA/1\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n", witness.url, witness.host)
	if e != nil {
		m.status = "write_" + reason(e)
		return
	}
	m.sent = elapsed()
	rd := bufio.NewReader(secure)
	if _, e := rd.Peek(1); e != nil {
		m.status = "headers_" + reason(e)
		return
	}
	m.first = elapsed()
	response, e := http.ReadResponse(rd, &http.Request{Method: "GET"})
	if e != nil {
		m.status = "headers_" + reason(e)
		return
	}
	m.code = response.StatusCode
	m.head = elapsed()
	if m.code != 204 {
		m.status = "http_" + strconv.Itoa(m.code)
		return
	}
	if response.ContentLength != 0 {
		m.status = "mismatch"
		return
	}
	response.Body.Close()
	m.status = "ok"
	return
}

func paired(args []string, duel bool) int {
	channels, interval, stagger, limit := lanes, 10*time.Second, 250*time.Millisecond, 360
	if duel {
		channels, interval, stagger, limit = coreLanes, 5*time.Second, 0, 720
	}
	if len(args) != 4 {
		return 1
	}
	epoch, e1 := strconv.ParseInt(args[0], 10, 64)
	rounds, e2 := strconv.Atoi(args[1])
	ip := net.ParseIP(args[3]).To4()
	if e1 != nil || e2 != nil || rounds < 1 || rounds > limit || ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return 1
	}
	base := time.UnixMilli(epoch)
	if time.Until(base) > 3*time.Minute || time.Since(base) > time.Second {
		return 2
	}
	out, err := os.OpenFile(args[2], os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return 20
	}
	defer out.Close()
	w := csv.NewWriter(out)
	header := []string{"slot", "lane", "unix_ms", "skew_ms", "source_port", "tcp_us", "socks_us", "tls_peer_us", "tls_done_us", "sent_us", "first_us", "head_us", "total_us", "status", "http"}
	if duel {
		header = append(header, "unix_us", "destination")
	}
	w.Write(header)
	w.Flush()
	failed := false
	for i := 0; i < rounds; i++ {
		var lock sync.Mutex
		var wg sync.WaitGroup
		endTest := false
		for k, l := range channels {
			due := base.Add(time.Duration(i)*interval + time.Duration(k)*stagger)
			wg.Add(1)
			go func(l pairedLane, due time.Time) {
				defer wg.Done()
				time.Sleep(time.Until(due))
				st := time.Now()
				byName := duel && i%2 == 0 && l.port != 0
				m := measure(l, ip, byName, st)
				fields := []any{i + 1, l.name, st.UnixMilli(), st.Sub(due).Milliseconds(), m.port, m.tcp, m.socks, m.peer, m.tlsDone, m.sent, m.first, m.head, m.total, m.status, m.code}
				if duel {
					kind := "ipv4"
					if byName {
						kind = "domain"
					}
					fields = append(fields, st.UnixMicro(), kind)
				}
				row := make([]string, len(fields))
				for j, v := range fields {
					row[j] = fmt.Sprint(v)
				}
				lock.Lock()
				defer lock.Unlock()
				w.Write(row)
				w.Flush()
				if m.status != "ok" {
					failed = true
				}
				if m.code == 429 || m.code == 403 {
					endTest = true
				}
			}(l, due)
		}
		wg.Wait()
		if w.Error() != nil {
			return 20
		}
		if endTest {
			return 11
		}
	}
	if failed {
		return 10
	}
	return 0
}
