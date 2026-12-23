package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Each client faces the same isolated reference server, with a pinned,
// short-lived certificate generated inside the guest. No outside destinations.
func encrypted(proto string, ports []int) (string, func()) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require(err == nil, "key")
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), DNSNames: []string{"local.invalid"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	require(err == nil, "cert")
	pin := sha256.Sum256(der)
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	require(err == nil, "pem")
	type obj = map[string]any
	var in, out, client []obj
	for i, p := range ports {
		name := fmt.Sprintf("test%d", i+1)
		sink := fmt.Sprintf("sink%d", i+1)
		port := 38861 + i
		out = append(out, obj{"name": sink, "type": "socks5", "server": "127.0.0.1", "port": p, "udp": true})
		a := obj{"listen": "127.0.0.1", "name": "in" + name, "port": port, "proxy": sink,
			"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			"private-key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))}
		b := obj{"name": name, "server": "127.0.0.1", "port": port, "udp": true, "fingerprint": hex.EncodeToString(pin[:])}
		if proto == "anytls" {
			a["type"] = "anytls"
			a["users"] = obj{"test": secret}
			b["type"] = "anytls"
			b["password"] = secret
			b["sni"] = "local.invalid"
		} else {
			user := fmt.Sprintf("%s-%s-4%s-8%s-%s", secret[:8], secret[8:12], secret[12:15], secret[15:18], secret[18:30])
			a["type"] = "vless"
			a["users"] = []obj{{"username": "test", "uuid": user}}
			b["type"] = "vless"
			b["uuid"] = user
			b["tls"] = true
			b["servername"] = "local.invalid"
			b["network"] = proto
			if proto == "grpc" {
				a["grpc-service-name"] = "fixture"
				b["grpc-opts"] = obj{"grpc-service-name": "fixture"}
			} else {
				a["xhttp-config"] = obj{"path": "/fixture", "mode": "stream-up"}
				b["xhttp-opts"] = obj{"path": "/fixture", "mode": "stream-up", "reuse-settings": obj{"max-concurrency": "16", "max-connections": "0", "h-max-request-times": "500", "h-max-reusable-secs": "120"}}
			}
		}
		in = append(in, a)
		client = append(client, b)
	}
	// Keep AnyTLS session registries independent, as they would be on two
	// separate upstream machines. The other transports support distinct inbounds.
	var stops []func()
	finish := func() {
		for _, stop := range stops {
			stop()
		}
	}
	for i := range in {
		dir, err := os.MkdirTemp(".", "server-")
		require(err == nil, "dir")
		root, _ := filepath.Abs(dir)
		listeners, proxies := in, out
		if proto == "anytls" {
			listeners, proxies = in[i:i+1], out[i:i+1]
		}
		data, _ := json.Marshal(obj{"listeners": listeners, "proxies": proxies, "rules": []string{"MATCH,REJECT"}, "log-level": "silent"})
		writeFile(root+"/config.yaml", data)
		server := exec.Command(libs+"/libmihomo.so", "-d", root)
		server.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		require(server.Start() == nil, "server")
		stops = append(stops, func() { server.Process.Signal(syscall.SIGTERM); server.Wait(); os.RemoveAll(dir) })
		for attempt := 0; attempt < 100; attempt++ {
			c, e := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", 38861+i), 100*time.Millisecond)
			if e == nil {
				c.Close()
				break
			}
			time.Sleep(20 * time.Millisecond)
			if attempt == 99 {
				finish()
				return "", func() {}
			}
		}
		if proto != "anytls" {
			break
		}
	}
	profile, _ := json.Marshal(obj{"proxies": client, "proxy-groups": []obj{{"name": "Orbsi", "type": "select", "proxies": []string{"test1", "test2"}}}, "rules": []string{"IP-CIDR,192.0.2.20/32,REJECT,no-resolve", "MATCH,Orbsi"}})
	return string(profile), finish
}
