package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// The test peers are in memory. No route or resolver is needed.
func TestSocksRequestAddressAndReply(t *testing.T) {
	for _, tc := range []struct {
		name     string
		byName   bool
		response []byte
		ok       bool
	}{
		{"IPv4", false, []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}, true},
		{"IPv6", false, append([]byte{5, 0, 0, 4}, make([]byte, 18)...), true},
		{"domain", false, []byte{5, 0, 0, 3, 1, 'a', 0, 0}, true},
		{"hostname request", true, []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}, true},
		{"refused", false, []byte{5, 5, 0, 1}, false},
		{"incomplete", false, []byte{5, 0, 0, 1, 127, 0}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := []byte{5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 1, 187}
			if tc.byName {
				want = append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len(witness.host))}, witness.host...)
				want = append(want, 1, 187)
			}
			a, b := net.Pipe()
			defer a.Close()
			a.SetDeadline(time.Now().Add(time.Second))
			b.SetDeadline(time.Now().Add(time.Second))
			request := make(chan []byte, 1)
			go func() {
				defer b.Close()
				payload := make([]byte, len(want))
				io.ReadFull(b, payload[:3])
				b.Write([]byte{5, 0})
				io.ReadFull(b, payload[3:])
				request <- payload
				b.Write(tc.response)
			}()
			err := socksConnect(a, net.ParseIP("192.0.2.1"), tc.byName)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
			if got := <-request; !bytes.Equal(got, want) {
				t.Fatal("changed request address or port")
			}
		})
	}
}

func TestPairedRunRejectsMissingOrUnsafeInputs(t *testing.T) {
	for _, args := range [][]string{nil, {"0", "0", "invalid", "192.0.2.1"}, {"0", "10", "invalid", "127.0.0.1"}, {"0", "10", "invalid", "::1"}, {"0", "10", "invalid", "not-an-ip"}} {
		for _, duel := range []bool{false, true} {
			if rc := paired(args, duel); rc != 1 {
				t.Fatalf("validation returned %d", rc)
			}
		}
	}
}

func TestDuelHasBoundedDurationAndRequiresScheduledStart(t *testing.T) {
	// Timestamp 0 must be rejected before any file or socket is opened.
	args := []string{"0", "720", "invalid", "192.0.2.1"}
	if paired(args, true) != 2 || paired(args, false) != 1 {
		t.Fatal("duel should allow 720 slots and pair should reject them")
	}
	args[1] = "721"
	if paired(args, true) != 1 {
		t.Fatal("duel accepted more than one hour")
	}
}
