//go:build darwin

package node

import (
	"context"
	"encoding/binary"
	"os"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxRouteReadsPerWake = 64

type darwinNetChangeSource struct{}

func newOSNetChangeSource() NetChangeSource {
	return &darwinNetChangeSource{}
}

func (s *darwinNetChangeSource) Events(ctx context.Context) (<-chan struct{}, error) {
	syscall.ForkLock.RLock()
	sockFD, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		syscall.ForkLock.RUnlock()
		return nil, err
	}
	unix.CloseOnExec(sockFD)
	syscall.ForkLock.RUnlock()
	if err := unix.SetNonblock(sockFD, true); err != nil {
		_ = unix.Close(sockFD)
		return nil, err
	}

	wakeR, wakeW, err := os.Pipe()
	if err != nil {
		_ = unix.Close(sockFD)
		return nil, err
	}

	out := make(chan struct{}, 1)
	loopDone := make(chan struct{})
	cancelDone := make(chan struct{})

	go func() {
		defer close(cancelDone)
		select {
		case <-ctx.Done():
			_ = wakeW.Close()
		case <-loopDone:
		}
	}()

	go func() {
		defer func() {
			close(loopDone)
			<-cancelDone
			_ = unix.Close(sockFD)
			_ = wakeW.Close()
			_ = wakeR.Close()
			close(out)
		}()

		buf := make([]byte, 8192)
		fds := []unix.PollFd{
			{Fd: int32(sockFD), Events: unix.POLLIN},
			{Fd: int32(wakeR.Fd()), Events: unix.POLLIN},
		}

		for {
			if ctx.Err() != nil {
				return
			}
			fds[0].Revents = 0
			fds[1].Revents = 0

			_, pollErr := unix.Poll(fds, -1)
			runtime.KeepAlive(wakeR)
			if pollErr != nil {
				if pollErr == unix.EINTR {
					continue
				}
				return
			}
			if fds[1].Revents != 0 || ctx.Err() != nil {
				return
			}
			if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
				return
			}
			if fds[0].Revents&unix.POLLIN == 0 {
				continue
			}

			notify := false
			for range maxRouteReadsPerWake {
				nr, readErr := unix.Read(sockFD, buf)
				if readErr != nil {
					if readErr == unix.EAGAIN || readErr == unix.EWOULDBLOCK {
						break
					}
					if readErr == unix.ENOBUFS {
						notify = true
						break
					}
					if readErr == unix.EINTR {
						continue
					}
					return
				}
				if nr <= 0 {
					break
				}
				if darwinRouteBufferHasAddrChange(buf[:nr]) {
					notify = true
				}
			}
			if notify {
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()

	return out, nil
}

func darwinRouteBufferHasAddrChange(data []byte) bool {
	for off := 0; off+4 <= len(data); {
		msgLen := int(binary.NativeEndian.Uint16(data[off : off+2]))
		version := data[off+2]
		msgType := data[off+3]
		if version == unix.RTM_VERSION {
			switch msgType {
			case unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO:
				return true
			}
		}
		if msgLen < 4 || off+msgLen > len(data) {
			break
		}
		off += msgLen
	}
	return false
}
