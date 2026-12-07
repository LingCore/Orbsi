package main

import (
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestAbortResetAndDeadlineAreDistinct(t *testing.T) {
	if deadline != 4*time.Second {
		t.Fatalf("request deadline changed: %v", deadline)
	}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{syscall.ECONNABORTED, "aborted"},
		{syscall.ECONNRESET, "reset"},
		{os.ErrDeadlineExceeded, "timeout"},
		{io.ErrUnexpectedEOF, "short_read"},
		{io.EOF, "eof"},
	} {
		if got := reason(&net.OpError{Op: "read", Net: "tcp", Err: tc.err}); got != tc.want {
			t.Errorf("%v classified as %s, expected %s", tc.err, got, tc.want)
		}
	}
}

func TestPayloadAndControlChecks(t *testing.T) {
	if !validBody(nil, 0) || !validBody([]byte("0000"), 4) ||
		validBody([]byte("0010"), 4) || validBody([]byte("000"), 4) || validBody([]byte("x"), 0) {
		t.Fatal("unexpected response validation")
	}
}
