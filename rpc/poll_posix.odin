#+build !windows
package rpc

import "core:sys/posix"
import tcp "core:net"

// Block until the socket has data (or EOF/error) to read, at most wait_ms.
// false: timed out, or poll itself failed.
_wait_readable :: proc(socket: tcp.TCP_Socket, wait_ms: int) -> bool {
	pfd := posix.pollfd{fd = posix.FD(socket), events = {.IN}}
	for {
		r := posix.poll(&pfd, 1, i32(wait_ms))
		if r > 0 { return true }
		if r == 0 { return false } // timed out
		if posix.errno() != .EINTR { return false }
	}
}
