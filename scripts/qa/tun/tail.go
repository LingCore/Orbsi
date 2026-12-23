package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sort"
	"sync/atomic"
	"time"
)

var associations atomic.Int64

// Both phases lose large replies. In the mixed phase only the competing
// TCP stream writes large records, with the UDP probe following 12 ms later.
func paired(m map[string]any) {
	tag := fmt.Sprintf("round-%d", m["round"])
	c := open(dst, 1, time.Second)
	require(c != nil, "tcp")
	defer c.Close()
	u, err := net.Dial("udp4", dst)
	require(err == nil, "udp")
	defer u.Close()
	require(probeUDP(u, 0, 0, time.Second), "warm")
	large := make([]byte, 1000)
	count := 72
	if suite == "paired3" {
		count = 100
	}
	for _, phase := range []string{"solo", "mixed"} {
		barrier(tag + "-" + phase)
		var slow, mixed []int
		m[phase] = distribution(count, func(i int) bool {
			large[0] = byte(i)
			if phase == "solo" {
				t := time.Now()
				ok := ping(u, large)
				if time.Since(t) > 150*time.Millisecond {
					slow = append(slow, i+1)
				}
				return ok
			}
			c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
			if _, err := c.Write(large); err != nil {
				return false
			}
			time.Sleep(12 * time.Millisecond)
			t := time.Now()
			ok := probeUDP(u, 2, byte(i), time.Second)
			dt := time.Since(t)
			if dt > 150*time.Millisecond {
				slow = append(slow, i+1)
			}
			// The caller must see only the datagram's RTT. Collect a
			// second series for this phase, independent of TCP completion.
			mixed = append(mixed, int(dt.Microseconds()))
			buf := make([]byte, len(large))
			_, err := io.ReadFull(c, buf)
			return ok && err == nil && bytes.Equal(buf, large)
		})
		if phase == "mixed" && len(mixed) == count {
			sort.Ints(mixed)
			m["mixed_udp_p50_us"] = mixed[(count-1)/2]
			m["mixed_udp_p95_us"] = mixed[(count*95-1)/100]
			m["mixed_udp_max_us"] = mixed[count-1]
		}
		m[phase+"_slow"] = slow
	}
	barrier(tag + "-done")
}

func silent(m map[string]any) {
	stream := open(dst, 1, time.Second)
	require(stream != nil, "tcp")
	defer stream.Close()
	u, err := net.Dial("udp4", dst)
	require(err == nil, "udp")
	defer u.Close()
	before := associations.Load()
	send := func(phase byte, n int) int {
		t := time.Now()
		ok := 0
		for i := 0; i < n; i++ {
			time.Sleep(time.Until(t.Add(time.Duration(i) * 200 * time.Millisecond)))
			if probeUDP(u, phase, byte(i), 155*time.Millisecond) {
				ok++
			}
		}
		return ok
	}
	m["warm"] = send(0, 21)
	blackout.Store(true)
	m["brief"] = send(1, 8)
	blackout.Store(false)
	m["healthy"] = send(2, 21)
	m["before_cut"] = associations.Load() - before
	pathEpoch.Add(1)
	t := time.Now()
	replies := 0
	for i := 0; i < 40; i++ {
		time.Sleep(time.Until(t.Add(time.Duration(i) * 200 * time.Millisecond)))
		if probeUDP(u, 3, byte(i), 155*time.Millisecond) {
			if replies == 0 {
				m["recovery_ms"] = elapsed(t)
			}
			replies++
		}
	}
	m["recovered"] = replies
	m["associations"] = associations.Load() - before
	m["kept"] = ping(stream, []byte("still-alive"))
}

// The old TLS connection still accepts all writes, but cannot return data.
// New connections can use the same server. No controller action is issued.
type returnPath struct {
	net.Conn
	generation uint64
}

func (c returnPath) Write(p []byte) (int, error) {
	if c.generation != pathEpoch.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func deadPool(m map[string]any) {
	live := open(dst, 1, time.Second)
	require(live != nil, "live")
	defer live.Close()
	require(ping(live, []byte("warm")), "warm")
	before := meter.total.Load()
	pathEpoch.Add(1)
	t := time.Now()
	m["stale"] = !ping(live, []byte("unanswered"))
	for i := 1; i <= 15; i++ {
		time.Sleep(time.Until(t.Add(time.Duration(i) * time.Second)))
		if dialEcho(1, 500*time.Millisecond) {
			m["first_new_ms"] = elapsed(t)
			break
		}
	}
	m["new_transports"] = meter.total.Load() - before
}
