package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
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
	before := associations.Load()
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
	m["associations"] = associations.Load() - before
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
var holdUntil atomic.Int64

type returnPath struct {
	net.Conn
	generation uint64
}

func (c returnPath) Write(p []byte) (int, error) {
	if suite == "flap" {
		time.Sleep(time.Until(time.Unix(0, holdUntil.Load())))
	}
	if suite == "deadpool" && c.generation != pathEpoch.Load() {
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

// Alternate imperfect but usable paths with a persistent failure. Count real
// associations and transports, not just control acknowledgements.
func flap(m map[string]any) {
	live := open(dst, 1, time.Second)
	require(live != nil && ping(live, []byte("warm")), "tcp")
	defer live.Close()
	u, err := net.Dial("udp4", dst)
	require(err == nil, "udp")
	defer u.Close()
	start := associations.Load()
	phase := byte(0)
	burst := func(n int, blocked bool) int {
		phase++
		blackout.Store(blocked)
		begin := time.Now()
		ok := 0
		for i := 0; i < n; i++ {
			time.Sleep(time.Until(begin.Add(time.Duration(i) * 200 * time.Millisecond)))
			if probeUDP(u, phase, byte(i), 150*time.Millisecond) {
				ok++
			}
		}
		time.Sleep(time.Until(begin.Add(time.Duration(n) * 200 * time.Millisecond)))
		blackout.Store(false)
		return ok
	}
	m["warm"] = burst(20, false)
	m["loss1"] = burst(8, true)
	m["between"] = burst(5, false)
	m["loss2"] = burst(10, true)
	m["healthy"] = burst(20, false)
	m["pre_cut"] = associations.Load() - start
	pathEpoch.Add(1)
	// The enclosing TLS gate must stay open for this UDP-only test.
	m["first"] = burst(27, false)
	m["first_count"] = associations.Load() - start
	m["second_loss"] = burst(15, true)
	m["after"] = burst(5, false)
	m["after_count"] = associations.Load() - start
	u.Close()

	// Hold (rather than discard) encrypted replies so the original HTTP/2
	// session can resume. Every fresh dial below also validates its exit.
	pause := func(d, probeAt time.Duration) (bool, bool) {
		t := time.Now()
		p := []byte{0xaa, byte(d / time.Millisecond)}
		holdUntil.Store(t.Add(d).UnixNano())
		live.SetDeadline(t.Add(5 * time.Second))
		if _, err := live.Write(p); err != nil {
			return false, false
		}
		time.Sleep(time.Until(t.Add(probeAt)))
		fresh := dialEcho(1, 2*time.Second)
		var b [2]byte
		_, err := io.ReadFull(live, b[:])
		return fresh, err == nil && bytes.Equal(p, b[:])
	}
	baseline := meter.total.Load()
	var held int
	for i := 0; i < 3; i++ {
		fresh, old := pause(1600*time.Millisecond, 1200*time.Millisecond)
		if fresh && old {
			held++
		}
	}
	m["brief_kept"] = held
	m["brief_new"] = meter.total.Load() - baseline
	fresh, old := pause(2800*time.Millisecond, 2100*time.Millisecond)
	m["long_fresh"] = fresh
	m["long_kept"] = old
	m["long_new"] = meter.total.Load() - baseline

	// A second pause inside the cooldown, with concurrent requests.
	holdUntil.Store(time.Now().Add(3200 * time.Millisecond).UnixNano())
	var wg sync.WaitGroup
	var successes atomic.Int64
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			time.Sleep(time.Duration(i) * 220 * time.Millisecond)
			if dialEcho(1, 5*time.Second) {
				successes.Add(1)
			}
		}(i)
	}
	wg.Wait()
	m["parallel_ok"] = successes.Load()
	m["total_new"] = meter.total.Load() - baseline
	m["original_ok"] = ping(live, []byte("final"))
}
