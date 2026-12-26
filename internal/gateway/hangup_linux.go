package gateway

import "golang.org/x/sys/unix"

// hungUp reports whether the peer of the socket fd has closed it, and not its sending side alone. A
// peer over TCP that closed in order looks like one that ended its sending side until it answers
// the next keepalive probe with a reset, or none.
func hungUp(fd uintptr) bool {
	p := []unix.PollFd{{Fd: int32(fd)}}
	_, err := unix.Poll(p, 0)
	for err == unix.EINTR {
		_, err = unix.Poll(p, 0)
	}
	return err == nil && p[0].Revents&(unix.POLLHUP|unix.POLLERR) != 0
}
