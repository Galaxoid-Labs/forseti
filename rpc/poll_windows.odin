package rpc

import tcp "core:net"
import win "core:sys/windows"

// Block until the socket has data (or EOF/error) to read, at most wait_ms.
// false: timed out, or WSAPoll itself failed.
_wait_readable :: proc(socket: tcp.TCP_Socket, wait_ms: int) -> bool {
	pfd := win.WSA_POLLFD{fd = win.SOCKET(socket), events = win.POLLRDNORM}
	return win.WSAPoll(&pfd, 1, i32(wait_ms)) > 0
}
