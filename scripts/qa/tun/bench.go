// Android-only synthetic, offline TUN comparison. No customer traffic or raw core logs.
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const dst = "192.0.2.9:19441"

var libs, secret, protocol string
var suite = "base"
var previous string
var output *os.File
var start = time.Now()

func record(obj any) { json.NewEncoder(output).Encode(obj); output.Sync() }
func require(ok bool, step string) {
	if !ok {
		panic(step)
	}
}
func elapsed(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }
func writeFile(path string, data []byte) {
	require(os.WriteFile(path+".next", data, 0600) == nil && os.Rename(path+".next", path) == nil, "write")
}
func node(index int) int {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require(err == nil, "listen")
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go serve(c, byte(index))
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// The fixture speaks SOCKS5, but never forwards an address outside the guest.
var regionChecks, protectedDials atomic.Int64
var offline atomic.Bool
var arrivals atomic.Int64

func serve(c net.Conn, id byte) {
	arrivals.Add(1)
	if blackout.Load() || (id == 1 && offline.Load()) {
		c.Close()
		return
	}
	defer c.Close()
	epoch := pathEpoch.Load()
	c.SetDeadline(time.Now().Add(90 * time.Second))
	if suite == "overnight" {
		c.SetDeadline(time.Now().Add(10 * time.Hour))
	} else if suite == "endurance" {
		c.SetDeadline(time.Now().Add(15 * time.Minute))
	}
	var b [260]byte
	read := func(n int) bool { _, err := io.ReadFull(c, b[:n]); return err == nil }
	if !read(2) || b[0] != 5 || !read(int(b[1])) {
		return
	}
	c.Write([]byte{5, 0})
	if !read(4) {
		return
	}
	cmd := b[1]
	switch b[3] {
	case 1:
		if !read(4) {
			return
		}
	case 3:
		if !read(1) {
			return
		}
		n := int(b[0])
		if !read(n) {
			return
		}
		if suite == "service" {
			switch string(b[:n]) {
			case "www.cloudflare.com":
				regionChecks.Add(1)
				return
			case "api.anthropic.com":
				protectedDials.Add(1)
				return
			}
		}
	case 4:
		if !read(16) {
			return
		}
	default:
		return
	}
	if !read(2) {
		return
	}
	if cmd == 3 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		associations.Add(1)
		defer u.Close()
		p := u.LocalAddr().(*net.UDPAddr).Port
		c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(p >> 8), byte(p)})
		go func() { io.Copy(io.Discard, c); u.Close() }()
		buf := make([]byte, 2048)
		for {
			n, src, err := u.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// Keep the old association alive but unreachable after a path change.
			if !blackout.Load() && epoch == pathEpoch.Load() && !dropUDP() {
				u.WriteToUDP(buf[:n], src)
			}
		}
	}
	c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 1, 1})
	if !read(1) {
		return
	}
	switch b[0] {
	case 'D':
		io.CopyN(c, repeat{}, size)
	case 'U':
		if n, _ := io.CopyN(io.Discard, c, size); n == size {
			c.Write([]byte{id})
		}
	case 'E':
		c.Write([]byte{id})
		if suite == "recovery" && id == 1 {
			replay(c)
		} else {
			io.Copy(c, c)
		}
	}
}

const size = 64 << 20

type repeat struct{}

func (repeat) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 123
	}
	return len(p), nil
}

type core struct {
	cmd    *exec.Cmd
	rust   bool
	events chan bool
	done   chan error
}

func spawn(name string) *core {
	rust := name != "mihomo" && name != "service"
	var cmd *exec.Cmd
	if rust {
		cmd = exec.Command(libs + "/lib" + name + ".so")
		cmd.Stdin = os.Stdin
	} else {
		binary := "/libmihomo.so"
		if name == "service" {
			binary = "/liborbsi_engine.so"
		}
		cmd = exec.Command(libs+binary, "-d", ".", "-f", "config.yaml")
		cmd.ExtraFiles = []*os.File{os.Stdin}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	out, _ := cmd.StdoutPipe()
	k := &core{cmd, rust, make(chan bool, 10), make(chan error, 1)}
	require(cmd.Start() == nil, "spawn")
	go func() {
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			if rust {
				var status struct {
					Running bool
					Faults  int
				}
				if json.Unmarshal(scanner.Bytes(), &status) == nil && status.Running && status.Faults == 0 {
					k.events <- true
				}
			}
		}
		k.done <- cmd.Wait()
	}()
	return k
}
func (k *core) stop() bool {
	k.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-k.done:
		return err == nil
	case <-time.After(3 * time.Second):
		k.cmd.Process.Kill()
		<-k.done
		return false
	}
}
func (k *core) action(change bool, id int) bool {
	if k.rust {
		c, e := net.DialTimeout("unix", fmt.Sprintf("qa-%d.sock", k.cmd.Process.Pid), time.Second)
		if e != nil {
			return false
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if change {
			id = 0
		}
		if _, err := c.Write([]byte{byte(id)}); err != nil {
			return false
		}
		var ack [1]byte
		_, err := io.ReadFull(c, ack[:])
		return err == nil && ack[0] == 1
	}
	method, path, body := "PUT", "/proxies/Orbsi", fmt.Sprintf(`{"name":"test%d"}`, id)
	if change {
		method, path, body = "POST", "/cache/transport/reset", ""
	}
	req, _ := http.NewRequest(method, "http://127.0.0.1:38777"+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	resp, e := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if e != nil {
		return false
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		return false
	}
	if change {
		flush, _ := http.NewRequest("POST", "http://127.0.0.1:38777/cache/dns/flush", nil)
		flush.Header.Set("Authorization", "Bearer "+secret)
		r, err := (&http.Client{Timeout: 2 * time.Second}).Do(flush)
		if err != nil {
			return false
		}
		r.Body.Close()
		return r.StatusCode == 204
	}
	return true
}
func (k *core) stats() (int, int, int) {
	base := fmt.Sprintf("/proc/%d/", k.cmd.Process.Pid)
	s, _ := os.ReadFile(base + "stat")
	fields := strings.Fields(string(s)[strings.LastIndex(string(s), ")")+1:])
	if len(fields) < 22 {
		return -1, -1, -1
	}
	val := func(i int) int { n, _ := strconv.Atoi(fields[i]); return n }
	fds, err := os.ReadDir(base + "fd")
	n := len(fds)
	if err != nil {
		n = -1
	}
	return (val(11) + val(12)) * 10, val(21) * os.Getpagesize() / 1024, n
}
func open(addr string, id byte, limit time.Duration) net.Conn {
	c, err := net.DialTimeout("tcp4", addr, limit)
	if err != nil {
		return nil
	}
	c.SetDeadline(time.Now().Add(limit))
	c.Write([]byte{'E'})
	var r [1]byte
	if _, e := io.ReadFull(c, r[:]); e != nil || r[0] != id {
		c.Close()
		return nil
	}
	return c
}
func ping(c net.Conn, p []byte) bool {
	if c == nil {
		return false
	}
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write(p); err != nil {
		return false
	}
	b := make([]byte, len(p))
	_, err := io.ReadFull(c, b)
	return err == nil && bytes.Equal(p, b)
}
func distribution(n int, test func(int) bool) map[string]any {
	var samples []int
	for i := 0; i < n; i++ {
		t := time.Now()
		if test(i) {
			samples = append(samples, int(time.Since(t).Microseconds()))
		}
	}
	sort.Ints(samples)
	stats := map[string]any{"n": n, "ok": len(samples)}
	if len(samples) > 0 {
		stats["p50_us"] = samples[(len(samples)-1)/2]
		stats["p95_us"] = samples[(len(samples)*95-1)/100]
		if len(samples) >= 100 {
			stats["p99_us"] = samples[(len(samples)*99-1)/100]
		}
	}
	return stats
}
func transfer(upload bool) float64 {
	c, err := net.DialTimeout("tcp4", dst, time.Second)
	if err != nil {
		return 0
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	t := time.Now()
	if upload {
		c.Write([]byte("U"))
		if _, err = io.CopyN(c, repeat{}, size); err != nil {
			return 0
		}
		if _, err = io.ReadFull(c, make([]byte, 1)); err != nil {
			return 0
		}
	} else {
		c.Write([]byte("D"))
		if _, err = io.CopyN(io.Discard, c, size); err != nil {
			return 0
		}
	}
	return float64(size) * 8 / 1e6 / time.Since(t).Seconds()
}
func concurrent() int {
	var wg sync.WaitGroup
	ok := make(chan bool, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := open(dst, 1, 2*time.Second)
			if c == nil {
				return
			}
			defer c.Close()
			for j := 0; j < 16; j++ {
				if !ping(c, []byte{byte(j)}) {
					return
				}
			}
			ok <- true
		}()
	}
	wg.Wait()
	return len(ok)
}
func dns(i int) bool {
	c, e := net.Dial("udp4", "198.18.0.2:53")
	if e != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(400 * time.Millisecond))
	q := []byte{0x12, byte(i), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	q = append(q, 5)
	q = append(q, fmt.Sprintf("qa%03d", i)...)
	q = append(q, 11)
	q = append(q, "orbsi-probe"...)
	q = append(q, 0, 0, 1, 0, 1)
	c.Write(q)
	var b [512]byte
	n, e := c.Read(b[:])
	return e == nil && n > len(q) && b[0] == 0x12 && b[1] == byte(i) && b[3]&15 == 0 && b[n-4] == 198 && b[n-3] == 18
}

// Keep the original TCP tunnel, and verify both an old and a new flow through
// repeated path notifications and selector changes. No retry of a lost stream.
func soak(k *core, m map[string]any) {
	live := open(dst, 1, time.Second)
	if live == nil {
		m["no_stream"] = true
		return
	}
	defer live.Close()
	cpu, startRSS, startFD := k.stats()
	t := time.Now()
	peak := startRSS
	var acks, fresh, beats, changes int
	var max time.Duration
	for i := 0; i < 240; i++ {
		time.Sleep(time.Until(t.Add(time.Duration(i+1) * 250 * time.Millisecond)))
		tick := time.Now()
		if i%20 == 10 {
			target := 2 - changes%2
			if k.action(true, target) && k.action(false, target) {
				acks++
			}
			if c := open(dst, byte(target), time.Second); c != nil {
				fresh++
				c.Close()
			}
			changes++
			_, rss, _ := k.stats()
			if rss > peak {
				peak = rss
			}
		}
		if ping(live, []byte{byte(i), 0x5a}) {
			beats++
		}
		if d := time.Since(tick); d > max {
			max = d
		}
	}
	end, mem, fd := k.stats()
	m["duration_ms"] = elapsed(t)
	m["max_tick_ms"] = float64(max.Microseconds()) / 1000
	m["acks"] = acks
	m["fresh"] = fresh
	m["beats"] = beats
	m["changes"] = changes
	m["cpu_ms"] = end - cpu
	m["rss_kib"] = startRSS
	m["peak_sample_kib"] = peak
	m["end_rss_kib"] = mem
	m["fd_start"] = startFD
	m["fd_end"] = fd
}

func run(name string, index int) {
	rust := name != "mihomo" && name != "service"
	m := map[string]any{"engine": name, "round": index, "protocol": protocol}
	record(map[string]any{"protocol": protocol, "starting": name, "t": elapsed(start)})
	t := time.Now()
	k := spawn(name)
	defer func() { t := time.Now(); m["stop"] = k.stop(); m["stop_ms"] = elapsed(t); record(m) }()
	for {
		select {
		case err := <-k.done:
			m["exit"] = fmt.Sprint(err)
			k.done <- err
			return
		default:
		}
		c := open(dst, 1, 120*time.Millisecond)
		if c != nil {
			c.Close()
			break
		}
		if elapsed(t) > 3500 {
			m["start_failed"] = true
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	m["ready_ms"] = elapsed(t)
	if rust {
		select {
		case <-k.events:
		case <-time.After(time.Second):
			m["status_failed"] = true
			return
		}
	}
	if suite == "service" {
		c := open(dst, 1, time.Second)
		if c == nil {
			m["no_stream"] = true
			return
		}
		defer c.Close()
		m["dns_ok"] = dns(5)
		if u, err := net.Dial("udp4", dst); err == nil {
			m["udp_ok"] = ping(u, []byte("warm"))
			u.Close()
		}
		m["blocked_before"] = blocked()
		switches(k, m, c)
		m["blocked_after"] = blocked()
		m["leaks"] = protectedDials.Load()
		m["checks"] = regionChecks.Load()
		return
	}
	if exercise(k, m) {
		return
	}
	if suite == "turnover" {
		// Exercise the UDP scanner in every process, without a bulk transfer
		// or a fixed delay between the last switch and shutdown.
		stream := open(dst, 1, time.Second)
		if stream == nil {
			m["no_stream"] = true
			return
		}
		defer stream.Close()
		if udp, err := net.Dial("udp4", dst); err == nil {
			m["udp_ok"] = ping(udp, []byte("warm"))
			udp.Close()
		}
		switches(k, m, stream)
		return
	}
	if suite == "pools" {
		checkPool(k, m)
		return
	}
	if suite == "soak" {
		soak(k, m)
		return
	}
	time.Sleep(300 * time.Millisecond)
	cpu0, rss0, fd0 := k.stats()
	m["rss_kib"] = rss0
	m["fd_start"] = fd0
	time.Sleep(time.Second)
	cpu1, _, _ := k.stats()
	m["idle_cpu_ms"] = cpu1 - cpu0
	t = time.Now()
	m["dial"] = distribution(100, func(i int) bool {
		c := open(dst, 1, 500*time.Millisecond)
		if c == nil {
			return false
		}
		c.Close()
		return true
	})
	stream := open(dst, 1, time.Second)
	if stream == nil {
		m["no_stream"] = true
		return
	}
	defer stream.Close()
	m["echo"] = distribution(300, func(i int) bool { return ping(stream, []byte{1, byte(i), 2, 3}) })
	m["parallel"] = concurrent()
	m["dns"] = distribution(20, dns)
	for _, n := range []int{64, 1100} {
		udp, e := net.Dial("udp4", dst)
		if e != nil {
			continue
		}
		udp.SetDeadline(time.Now().Add(400 * time.Millisecond))
		if ping(udp, []byte("warm")) {
			p := make([]byte, n)
			m[fmt.Sprintf("udp%d", n)] = distribution(150, func(i int) bool { p[0] = byte(i); return ping(udp, p) })
		}
		udp.Close()
	}
	cpu2, _, _ := k.stats()
	m["small_cpu_ms"] = cpu2 - cpu1
	m["small_wall_ms"] = elapsed(t)
	m["down_mbps"] = transfer(false)
	m["up_mbps"] = transfer(true)
	cpu3, rss3, fd3 := k.stats()
	m["transfer_cpu_ms"] = cpu3 - cpu2
	m["load_rss_kib"] = rss3
	m["fd_load"] = fd3
	switches(k, m, stream)
	stream.Close()
	time.Sleep(2 * time.Second)
	_, rss4, fd4 := k.stats()
	m["end_rss_kib"] = rss4
	m["fd_end"] = fd4
}

func blocked() bool {
	c, e := net.Dial("udp4", "198.18.0.2:53")
	if e != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	q := []byte{0x20, 0x35, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, part := range strings.Split("api.anthropic.com", ".") {
		q = append(q, byte(len(part)))
		q = append(q, part...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	c.Write(q)
	var buf [512]byte
	n, e := c.Read(buf[:])
	if e != nil || n < len(q)+4 || buf[n-4] != 198 || buf[n-3] != 18 {
		return false
	}
	before := regionChecks.Load()
	addr := net.IP(buf[n-4:n]).String() + ":443"
	conn, e := net.DialTimeout("tcp4", addr, 4*time.Second)
	if e == nil {
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(6 * time.Second))
		conn.Write([]byte("GET / HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n"))
		n, err := conn.Read(buf[:])
		if n > 0 || os.IsTimeout(err) {
			return false
		}
	}
	return regionChecks.Load() > before && protectedDials.Load() == 0
}
func switches(k *core, m map[string]any, stream net.Conn) {
	t := time.Now()
	m["network_ok"] = k.action(true, 1)
	m["network_ms"] = elapsed(t)
	m["network_kept"] = ping(stream, []byte("path"))
	// Only refuse new dials to the current node. No client-side auto-failover
	// runs here: the driver explicitly requests a switch on both controllers.
	offline.Store(true)
	attempts := arrivals.Load()
	failed := open(dst, 1, 500*time.Millisecond)
	m["outage_seen"] = failed == nil && arrivals.Load() > attempts
	if failed != nil {
		failed.Close()
	}
	t = time.Now()
	m["switch_ok"] = k.action(false, 2)
	m["switch_kept"] = ping(stream, []byte("switch"))
	c := open(dst, 2, time.Second)
	m["switch_new"] = c != nil
	m["recovery_ms"] = elapsed(t)
	offline.Store(false)
	if c != nil {
		c.Close()
	}
	attempts = arrivals.Load()
	c = open("192.0.2.20:19442", 2, 400*time.Millisecond)
	m["reject"] = c == nil && attempts == arrivals.Load()
	if c != nil {
		c.Close()
	}
	m["select"] = distribution(24, func(i int) bool { return k.action(false, 1+i%2) })
	m["churn"] = distribution(24, func(i int) bool {
		id := 1 + i%2
		if !k.action(false, id) {
			return false
		}
		probe := open(dst, byte(id), time.Second)
		if probe == nil {
			return false
		}
		probe.Close()
		return ping(stream, []byte("survive"))
	})
}
func main() {
	libs = os.Args[1]
	if os.Chdir(os.Args[2]) != nil {
		os.Exit(2)
	}
	os.Setenv("TMPDIR", os.Args[2])
	os.Setenv("HOME", os.Args[2])
	os.Setenv("LD_LIBRARY_PATH", libs)
	output, _ = os.Create("metrics")
	defer output.Close()
	defer func() {
		if e := recover(); e != nil {
			record(map[string]any{"error": "runner_failed"})
			os.Exit(3)
		}
	}()
	ports := []int{node(1), node(2)}
	base := fmt.Sprintf("proxies:\n  - {name: test1, type: socks5, server: 127.0.0.1, port: %d, udp: true}\n  - {name: test2, type: socks5, server: 127.0.0.1, port: %d, udp: true}\nproxy-groups:\n  - {name: Orbsi, type: select, proxies: [test1,test2]}\nrules:\n  - IP-CIDR,192.0.2.20/32,REJECT,no-resolve\n  - MATCH,Orbsi\n", ports[0], ports[1])
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require(err == nil, "entropy")
	secret = hex.EncodeToString(key)
	if suite == "service" {
		protocol = "socks5"
		compare(base, []string{"service", "mihomo"})
		return
	}
	if suite == "base" || suite == "silent" || suite == "recovery" || suite == "rebind" || suite == "compare" || suite == "turnover" {
		protocol = "socks5"
		compare(base, []string{"rust", "mihomo", "mihomo", "rust", "mihomo", "rust", "rust", "mihomo"})
		if suite == "base" {
			return
		}
	}
	if suite == "soak" {
		protocol = "grpc"
		raw, finish := encrypted(protocol, ports)
		require(raw != "", "reference")
		defer finish()
		compare(raw, []string{"rust", "mihomo"})
		return
	}
	protocols := suite
	if suite == "compare" || suite == "silent" || suite == "recovery" || suite == "rebind" || suite == "weak" || suite == "pools" || suite == "turnover" {
		protocols = "anytls,grpc,xhttp"
	}
	if suite == "paired" || suite == "paired3" || suite == "deadpool" || suite == "flap" || suite == "endurance" || suite == "overnight" || suite == "power" {
		protocols = "grpc"
	}
	for _, proto := range strings.Split(protocols, ",") {
		protocol = proto
		raw, finish := encrypted(proto, ports)
		if raw == "" {
			record(map[string]any{"protocol": proto, "error": "server_start"})
			continue
		}
		compare(raw, []string{"rust", "mihomo", "mihomo", "rust"})
		finish()
	}
}
func compare(profile string, engines []string) {
	writeFile("profile.yaml", []byte(profile))
	defer os.Remove("profile.yaml")
	prepare := "prepare"
	if suite == "service" {
		prepare = "prepare-service"
	}
	cmd := exec.Command(libs+"/librust.so", prepare)
	cmd.Stdin = strings.NewReader(secret)
	cfg, err := cmd.Output()
	require(err == nil && len(cfg) > 100, "prepare")
	writeFile("config.yaml", cfg)
	defer os.Remove("config.yaml")
	if previous == "yes" {
		engines = []string{"previous", "rust", "mihomo", "mihomo", "rust", "previous"}
		if suite == "deadpool" || suite == "flap" || suite == "silent" || suite == "soak" || suite == "rebind" {
			engines = engines[:3]
		}
	}
	if (suite == "deadpool" || suite == "flap" || suite == "silent" || suite == "recovery" || suite == "rebind") && previous == "" || suite == "power" || suite == "endurance" || suite == "weak" {
		engines = []string{"rust", "mihomo"}
	}
	if suite == "endurance" || suite == "overnight" {
		// Optional marker for two concurrent disposable guests, same APK.
		if _, err := os.Stat("rust-only"); err == nil {
			engines = []string{"rust"}
		} else if _, err := os.Stat("mihomo-only"); err == nil {
			engines = []string{"mihomo"}
		}
	}
	if suite == "overnight" {
		require(len(engines) == 1, "one engine per guest")
	}
	pause := 500 * time.Millisecond
	if suite == "turnover" {
		pause = 150 * time.Millisecond
		engines = []string{"rust", "mihomo", "mihomo", "rust"}
		if previous == "yes" {
			// Balance position across all six permutations.
			engines = []string{
				"previous", "rust", "mihomo", "mihomo", "rust", "previous",
				"rust", "mihomo", "previous", "previous", "mihomo", "rust",
				"mihomo", "previous", "rust", "rust", "previous", "mihomo",
			}
		} else {
			engines = append(engines, engines...)
		}
	}
	for i, name := range engines {
		run(name, i+1)
		time.Sleep(pause)
	}
}
