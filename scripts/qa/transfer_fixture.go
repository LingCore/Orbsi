// Guest-only loopback fixture for the Orbsi reconnect/transfer regression.
// Build with the standard Go toolchain. Run "fixtures DIR" and "server" in the
// guest, then "client SECONDS [PROGRESS_FILE]" from an independent guest process
// routed through the VPN. Only the reserved test destination receives a response.
// The client prints verified bytes in each direction and exits nonzero on failure.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const destination = "192.0.2.77:21327"
const ioBudget = 4 * time.Second

func failure(stage string, total uint64, start time.Time, err error) {
	var netErr net.Error
	note(stage, "verified_bytes", total, "elapsed_ms", time.Since(start).Milliseconds(),
		"timeout", errors.As(err, &netErr) && netErr.Timeout(), "error", err)
}

func note(args ...interface{}) {
	fmt.Fprintln(os.Stderr, append([]interface{}{time.Now().Format(time.RFC3339Nano)}, args...)...)
}

var block = bytes.Repeat([]byte("Orbsi-guest-qa!."), 2048)

func serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(ioBudget))
	h := make([]byte, 4)
	if _, e := io.ReadFull(c, h[:2]); e != nil || h[0] != 5 {
		return
	}
	m := make([]byte, h[1])
	io.ReadFull(c, m)
	c.Write([]byte{5, 0})
	if _, e := io.ReadFull(c, h); e != nil || h[1] != 1 {
		return
	}
	if h[3] != 1 {
		return
	}
	d := make([]byte, 6)
	if _, e := io.ReadFull(c, d); e != nil {
		return
	}
	if net.JoinHostPort(net.IP(d[:4]).String(), fmt.Sprint(binary.BigEndian.Uint16(d[4:]))) != destination {
		return
	}
	c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	c.Write([]byte("ORBSI-LAB\n"))
	buf := make([]byte, len(block))
	var n uint64
	note("open", c.RemoteAddr())
	for {
		// An active stream must not hit an artificial whole-session deadline.
		c.SetDeadline(time.Now().Add(ioBudget))
		if _, e := io.ReadFull(c, buf); e != nil {
			note("server read", c.RemoteAddr(), n, e)
			return
		}
		if !bytes.Equal(buf, block) {
			note("payload mismatch", n)
			return
		}
		if _, e := c.Write(buf); e != nil {
			note("server write", n, e)
			return
		}
		n += uint64(len(buf))
	}
}

func gen(n int) string {
	var b strings.Builder
	b.Grow(n * 80)
	b.WriteString("proxies:\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "  - {name: QA-%05d, type: socks5, server: 127.0.0.1, port: 38671}\n", i)
	}
	return b.String()
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: fixture fixtures DIR | server | client SECONDS [PROGRESS_FILE]")
		os.Exit(1)
	}
	op := os.Args[1]
	if op == "fixtures" {
		if len(os.Args) != 3 {
			os.Exit(1)
		}
		dir := os.Args[2]
		if err := os.MkdirAll(dir, 0700); err != nil {
			panic(err)
		}
		for _, n := range []int{1, 2500, 10000} {
			if err := os.WriteFile(fmt.Sprintf("%s/n%d.yaml", dir, n), []byte(gen(n)), 0600); err != nil {
				panic(err)
			}
		}
		return
	}
	if op == "server" {
		docs := map[string]string{}
		for _, n := range []int{2500, 10000} {
			docs[fmt.Sprintf("/%d", n)] = gen(n)
		}
		go func() {
			http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				data, ok := docs[r.URL.Path]
				if !ok {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Disposition", "attachment; filename=Import"+r.URL.Path[1:]+".yaml")
				w.Write([]byte(data))
			})
			if e := http.ListenAndServe("127.0.0.1:38672", nil); e != nil {
				panic(e)
			}
		}()
		l, e := net.Listen("tcp4", "127.0.0.1:38671")
		if e != nil {
			panic(e)
		}
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go serve(c)
		}
	}
	if op == "client" {
		if len(os.Args) < 3 || len(os.Args) > 4 {
			os.Exit(1)
		}
		seconds, err := strconv.Atoi(os.Args[2])
		if err != nil || seconds < 0 {
			os.Exit(1)
		}
		start := time.Now()
		total := atomic.Uint64{}
		done := make(chan struct{})
		if len(os.Args) > 3 {
			go func() {
				for {
					select {
					case <-done:
						return
					case <-time.After(time.Second):
						os.WriteFile(os.Args[3], []byte(fmt.Sprint(total.Load())), 0600)
					}
				}
			}()
		}
		defer close(done)
		c, e := net.DialTimeout("tcp4", destination, time.Second*3)
		if e != nil {
			failure("client dial", 0, start, e)
			os.Exit(2)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(ioBudget))
		h := make([]byte, 10)
		if _, e = io.ReadFull(c, h); e != nil || string(h) != "ORBSI-LAB\n" {
			failure("client greeting", 0, start, e)
			os.Exit(3)
		}
		buf := make([]byte, len(block))
		for {
			tick := time.Now()
			c.SetDeadline(tick.Add(ioBudget))
			if _, e = c.Write(block); e != nil {
				failure("client write", total.Load(), tick, e)
				os.Exit(4)
			}
			if _, e = io.ReadFull(c, buf); e != nil {
				failure("client read", total.Load(), tick, e)
				os.Exit(5)
			}
			if !bytes.Equal(buf, block) {
				note("client mismatch", "verified_bytes", total.Load(), "elapsed_ms", time.Since(tick).Milliseconds())
				os.Exit(6)
			}
			total.Add(uint64(len(buf)))
			if time.Since(start) >= time.Duration(seconds)*time.Second {
				break
			}
			time.Sleep(time.Until(tick.Add(time.Second / 16)))
		}
		fmt.Println(total.Load())
		return
	}
	panic("unknown action")
}
