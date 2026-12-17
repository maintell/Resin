//go:build windows

package proxy

import "syscall"

// Winsock reports socket failures with Winsock error codes (for example
// 10054 WSAECONNRESET) instead of the POSIX-style values that syscall's
// ECONNRESET and friends hold on Windows. Keep the platform mapping separate
// so non-Windows builds are unaffected.
const (
	wsaErrnoConnRefused syscall.Errno = 10061 // WSAECONNREFUSED
	wsaErrnoTimedOut    syscall.Errno = 10060 // WSAETIMEDOUT
	wsaErrnoNetUnreach  syscall.Errno = 10051 // WSAENETUNREACH
	wsaErrnoHostUnreach syscall.Errno = 10065 // WSAEHOSTUNREACH
)

func normalizePlatformErrno(errno syscall.Errno) (string, bool) {
	switch errno {
	case syscall.WSAECONNRESET:
		return "ECONNRESET", true
	case syscall.WSAECONNABORTED:
		return "ECONNABORTED", true
	case wsaErrnoConnRefused:
		return "ECONNREFUSED", true
	case wsaErrnoTimedOut:
		return "ETIMEDOUT", true
	case wsaErrnoNetUnreach:
		return "ENETUNREACH", true
	case wsaErrnoHostUnreach:
		return "EHOSTUNREACH", true
	case syscall.ERROR_BROKEN_PIPE:
		return "EPIPE", true
	default:
		return "", false
	}
}
