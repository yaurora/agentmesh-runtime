//go:build linux

package node

import (
	"context"
	"os"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxNetlinkReadsPerWake = 64

type linuxNetChangeSource struct{}

func newOSNetChangeSource() NetChangeSource {
	return &linuxNetChangeSource{}
}

func (s *linuxNetChangeSource) Events(ctx context.Context) (<-chan struct{}, error) {
	sockFD, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(sockFD, true); err != nil {
		_ = unix.Close(sockFD)
		return nil, err
	}
	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_LINK,
	}
	if err := unix.Bind(sockFD, sa); err != nil {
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
			for range maxNetlinkReadsPerWake {
				nr, _, readErr := unix.Recvfrom(sockFD, buf, 0)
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
				msgs, parseErr := syscall.ParseNetlinkMessage(buf[:nr])
				if parseErr != nil {
					continue
				}
				for _, m := range msgs {
					switch m.Header.Type {
					case unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_NEWLINK, unix.RTM_DELLINK:
						notify = true
					}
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
