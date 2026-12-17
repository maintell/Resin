//go:build windows

package proxy

import (
	"net"
	"os"
	"syscall"
	"testing"
)

func TestNormalizeErrno_WindowsSocketErrors(t *testing.T) {
	cases := []struct {
		name  string
		errno syscall.Errno
		want  string
	}{
		{name: "connection-reset", errno: syscall.WSAECONNRESET, want: "ECONNRESET"},
		{name: "connection-aborted", errno: syscall.WSAECONNABORTED, want: "ECONNABORTED"},
		{name: "connection-refused", errno: syscall.Errno(10061), want: "ECONNREFUSED"},
		{name: "timed-out", errno: syscall.Errno(10060), want: "ETIMEDOUT"},
		{name: "network-unreachable", errno: syscall.Errno(10051), want: "ENETUNREACH"},
		{name: "host-unreachable", errno: syscall.Errno(10065), want: "EHOSTUNREACH"},
		{name: "broken-pipe", errno: syscall.ERROR_BROKEN_PIPE, want: "EPIPE"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeErrno(tc.errno); got != tc.want {
				t.Fatalf("normalizeErrno(%d): got %q, want %q", tc.errno, got, tc.want)
			}
		})
	}
}

func TestSummarizeUpstreamError_WindowsSocketReset(t *testing.T) {
	err := &os.SyscallError{
		Syscall: "wsarecv",
		Err:     syscall.WSAECONNRESET,
	}
	detail := summarizeUpstreamError(err)
	if detail.Errno != "ECONNRESET" {
		t.Fatalf("errno: got %q, want %q", detail.Errno, "ECONNRESET")
	}
	if detail.Kind != "connection_reset" {
		t.Fatalf("kind: got %q, want %q", detail.Kind, "connection_reset")
	}
}

func TestIsClientReadResetError_WindowsSocketReset(t *testing.T) {
	err := &net.OpError{
		Op:  "read",
		Err: &os.SyscallError{Syscall: "wsarecv", Err: syscall.WSAECONNRESET},
	}
	if !isClientReadResetError(err) {
		t.Fatal("expected Windows connection reset error to be classified as client read reset")
	}
}
