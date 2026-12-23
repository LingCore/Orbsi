package main

import (
	"bytes"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"
)

// The SOCKS fixture pins a UDP association to its original return path.
// Blackhole only its replies. Closing the socket would signal the failure.
var pathEpoch atomic.Uint64
var datagrams atomic.Int64
var lossy, blackout atomic.Bool

func dropUDP() bool { return lossy.Load() && datagrams.Add(1)%10 == 0 }

func replay(c net.Conn) {
	var buf [1024]byte
	for {
		n, err := c.Read(buf[:])
		if err != nil || offline.Load() {
			return
		}
		if _, err = c.Write(buf[:n]); err != nil {
			return
		}
	}
}

func exercise(k *core, m map[string]any) bool {
	switch suite {
	case "flap":
		flap(m)
	case "deadpool":
		deadPool(m)
	case "paired", "paired3":
		paired(m)
	case "silent":
		silent(m)
	case "power", "weak":
		adverse(k, m)
	case "endurance", "overnight":
		endurance(k, m)
	case "rebind":
		rebind(k, m)
	case "recovery":
		recoverPath(k, m)
	default:
		return false
	}
	return true
}

// Each retry has a different payload. A late echo cannot count as success.
func probeUDP(c net.Conn, phase, index byte, limit time.Duration) bool {
	p := []byte{phase, index, 0x5a, 0xa5}
	c.SetDeadline(time.Now().Add(limit))
	if _, err := c.Write(p); err != nil {
		return false
	}
	var buf [32]byte
	for {
		n, err := c.Read(buf[:])
		if err != nil {
			return false
		}
		if bytes.Equal(p, buf[:n]) {
			return true
		}
	}
}

func retryUDP(c net.Conn, m map[string]any, label string, phase byte) {
	t := time.Now()
	for i := 1; i <= 5; i++ {
		if probeUDP(c, phase, byte(i), 180*time.Millisecond) {
			m[label+"_ms"] = elapsed(t)
			m[label+"_try"] = i
			return
		}
	}
	m[label+"_try"] = 0
}

func dialEcho(id byte, limit time.Duration) bool {
	c := open(dst, id, limit)
	if c == nil {
		return false
	}
	defer c.Close()
	return ping(c, []byte("proof"))
}

func recoverPath(k *core, m map[string]any) {
	tcp := open(dst, 1, time.Second)
	if tcp == nil {
		m["no_stream"] = true
		return
	}
	defer tcp.Close()
	udp, err := net.Dial("udp4", dst)
	if err != nil {
		return
	}
	defer udp.Close()
	m["warm"] = probeUDP(udp, 0, 0, time.Second)
	datagrams.Store(0)
	lossy.Store(true)
	m["loss"] = distribution(40, func(i int) bool { return probeUDP(udp, 1, byte(i), 80*time.Millisecond) })
	lossy.Store(false)
	m["sent"] = datagrams.Load()
	pathEpoch.Add(1)
	m["stale"] = !probeUDP(udp, 2, 0, 100*time.Millisecond)
	m["notify"] = k.action(true, 1)
	m["kept"] = ping(tcp, []byte("before"))
	retryUDP(udp, m, "handoff", 3)
	m["new_tcp"] = dialEcho(1, time.Second)
	// Cut both exits, then bring back the second while the first still rejects dials
	// and tears down the old TCP echo on its next packet.
	blackout.Store(true)
	offline.Store(true)
	m["cut"] = !ping(tcp, []byte("cut"))
	m["blocked"] = !dialEcho(1, 350*time.Millisecond)
	m["udp_blocked"] = !probeUDP(udp, 5, 0, 100*time.Millisecond)
	time.Sleep(400 * time.Millisecond)
	blackout.Store(false)
	t := time.Now()
	m["fallback"] = k.action(false, 2) && dialEcho(2, time.Second)
	m["fallback_ms"] = elapsed(t)
	time.Sleep(200 * time.Millisecond)
	offline.Store(false)
	t = time.Now()
	m["restored"] = k.action(false, 1) && dialEcho(1, time.Second)
	m["restored_ms"] = elapsed(t)
	// Only pause the child we spawned. The old UDP route expires while asleep.
	if k.cmd.Process.Signal(syscall.SIGSTOP) != nil {
		return
	}
	pathEpoch.Add(1)
	time.Sleep(600 * time.Millisecond)
	t = time.Now()
	if k.cmd.Process.Signal(syscall.SIGCONT) != nil {
		return
	}
	m["wake"] = k.action(true, 1) && dns(11) && dialEcho(1, time.Second)
	m["wake_ms"] = elapsed(t)
	retryUDP(udp, m, "resume", 4)
}

// Each engine runs uninterrupted in a fresh guest. Keep the original two
// sockets for the full test, including after a failed response.
func endurance(k *core, m map[string]any) {
	stream := open(dst, 1, time.Second)
	if stream == nil {
		m["no_stream"] = true
		return
	}
	defer stream.Close()
	udp, err := net.Dial("udp4", dst)
	if err != nil {
		return
	}
	defer udp.Close()
	ticks, step, rotate, sampleEvery := 1440, 250*time.Millisecond, 10, 60
	if suite == "overnight" {
		ticks, step, rotate, sampleEvery = 8*3600, time.Second, 30, 60
		if _, err := os.Stat("smoke"); err == nil {
			ticks, sampleEvery = 65, 5
		}
	}
	m["ticks"] = ticks
	t := time.Now()
	base, _, _ := k.stats()
	var tcpOK, udpOK, dnsOK, fresh, acks, late int
	var samples [][4]int
	sample := func(i int) {
		cpu, rss, fd := k.stats()
		samples = append(samples, [4]int{i, cpu - base, rss, fd})
		record(map[string]any{"tick": i, "engine": m["engine"], "tcp": tcpOK, "udp": udpOK, "fresh": fresh, "fd": fd, "rss_kib": rss})
	}
	sample(0)
	for i := 1; i <= ticks; i++ {
		target := t.Add(time.Duration(i) * step)
		time.Sleep(time.Until(target))
		if time.Since(target) > step {
			late++
			// A suspended guest cannot make up missed heartbeats in a burst.
			if suite == "overnight" && time.Since(target) > 5*time.Second {
				m["interrupted"] = true
				break
			}
		}
		if i%rotate == 0 {
			id := 1 + i/rotate%2
			if k.action(true, id) && k.action(false, id) {
				acks++
			}
			if dialEcho(byte(id), time.Second) {
				fresh++
			}
			if dns(i / rotate) {
				dnsOK++
			}
		}
		if ping(stream, []byte{byte(i >> 8), byte(i), 0xaa}) {
			tcpOK++
		}
		if probeUDP(udp, byte(i>>8), byte(i), 200*time.Millisecond) {
			udpOK++
		}
		if i%sampleEvery == 0 {
			sample(i)
		}
		if time.Since(t) > time.Duration(ticks)*step+40*time.Second {
			break
		}
	}
	m["samples"] = samples
	m["tcp"] = tcpOK
	m["udp"] = udpOK
	m["dns"] = dnsOK
	m["acks"] = acks
	m["fresh"] = fresh
	m["late_ticks"] = late
	m["duration_ms"] = elapsed(t)
}

// Synchronize with the guest-only NetEm/Doze driver. The APK never runs
// privileged commands and the driver accepts no commands from app storage.
func barrier(name string) {
	writeFile(name+".ready", nil)
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(name + ".go"); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	panic("guest barrier timeout")
}

func adverse(k *core, m map[string]any) {
	tag := protocol + "-" + m["engine"].(string)
	tcp := open(dst, 1, time.Second)
	if tcp == nil {
		m["no_stream"] = true
		return
	}
	defer tcp.Close()
	udp, err := net.Dial("udp4", dst)
	if err != nil {
		return
	}
	defer udp.Close()
	m["warm"] = probeUDP(udp, 0, 0, time.Second)
	if suite == "weak" {
		barrier(tag + "-weak")
		m["tcp"] = distribution(30, func(i int) bool { return ping(tcp, []byte{0xaa, byte(i)}) })
		m["udp"] = distribution(20, func(i int) bool { return probeUDP(udp, 1, byte(i), time.Second) })
		m["fresh"] = distribution(6, func(i int) bool { return dialEcho(1, 2*time.Second) })
		barrier(tag + "-down")
		t := time.Now()
		// Send data into a 100% packet blackhole. Check whether TCP can
		// retransmit the exact bytes when the same network is restored.
		tcp.SetDeadline(t.Add(7 * time.Second))
		p := []byte("in-flight")
		_, err = tcp.Write(p)
		m["udp_blocked"] = !probeUDP(udp, 2, 0, 250*time.Millisecond)
		barrier(tag + "-up")
		resumed := time.Now()
		buf := make([]byte, len(p))
		_, readErr := io.ReadFull(tcp, buf)
		m["kept"] = err == nil && readErr == nil && bytes.Equal(p, buf)
		m["inflight_ms"] = elapsed(t)
		m["after_up_ms"] = elapsed(resumed)
	} else {
		pathEpoch.Add(1)
		t := time.Now()
		barrier(tag + "-sleep")
		m["idle_wait_ms"] = elapsed(t)
		m["kept"] = ping(tcp, []byte("awake"))
	}
	t := time.Now()
	m["notify"] = k.action(true, 1)
	m["post_dns"] = dns(21)
	m["post_tcp"] = dialEcho(1, time.Second)
	m["post_ms"] = elapsed(t)
	retryUDP(udp, m, "post_udp", 3)
	m["old_after_notify"] = ping(tcp, []byte("path"))
}

// A fresh source port is the positive control. Keep sending on the old
// socket even after a timeout, without switching nodes or restarting.
func rebind(k *core, m map[string]any) {
	old, err := net.Dial("udp4", dst)
	if err != nil {
		return
	}
	defer old.Close()
	m["warm"] = probeUDP(old, 0, 0, time.Second)
	pathEpoch.Add(1)
	m["stale"] = !probeUDP(old, 1, 0, 150*time.Millisecond)
	m["notify"] = k.action(true, 1)
	fresh, err := net.Dial("udp4", dst)
	if err != nil {
		return
	}
	defer fresh.Close()
	var original, control int
	start := time.Now()
	for i := 0; i < 25; i++ {
		time.Sleep(time.Until(start.Add(time.Duration(i) * 200 * time.Millisecond)))
		if probeUDP(old, 2, byte(i), 150*time.Millisecond) {
			original++
		}
		if probeUDP(fresh, 3, byte(i), 150*time.Millisecond) {
			control++
		}
	}
	time.Sleep(time.Until(start.Add(5 * time.Second)))
	m["duration_ms"] = elapsed(start)
	m["original"] = original
	m["control"] = control
}
