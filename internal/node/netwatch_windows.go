//go:build windows

package node

import (
	"context"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapiDLL              = windows.NewLazySystemDLL("iphlpapi.dll")
	procNotifyAddrChange     = iphlpapiDLL.NewProc("NotifyAddrChange")
	procCancelIPChangeNotify = iphlpapiDLL.NewProc("CancelIPChangeNotify")
)

type windowsNetChangeSource struct{}

func newOSNetChangeSource() NetChangeSource {
	return &windowsNetChangeSource{}
}

func (s *windowsNetChangeSource) Events(ctx context.Context) (<-chan struct{}, error) {
	if err := procNotifyAddrChange.Find(); err != nil {
		return nil, err
	}
	if err := procCancelIPChangeNotify.Find(); err != nil {
		return nil, err
	}

	addrEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	cancelEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(addrEvent)
		return nil, err
	}

	out := make(chan struct{}, 1)
	loopDone := make(chan struct{})

	go func() {
		select {
		case <-ctx.Done():
			_ = windows.SetEvent(cancelEvent)
		case <-loopDone:
		}
	}()

	go func() {
		defer func() {
			close(loopDone)
			_ = windows.CloseHandle(addrEvent)
			_ = windows.CloseHandle(cancelEvent)
			close(out)
		}()

		handles := []windows.Handle{addrEvent, cancelEvent}
		ov := new(windows.Overlapped)

		for {
			if ctx.Err() != nil {
				return
			}
			_ = windows.ResetEvent(addrEvent)
			*ov = windows.Overlapped{HEvent: addrEvent}
			var notifyHandle windows.Handle

			r1, _, _ := procNotifyAddrChange.Call(
				uintptr(unsafe.Pointer(&notifyHandle)),
				uintptr(unsafe.Pointer(ov)),
			)
			switch r1 {
			case 0:
				select {
				case out <- struct{}{}:
				default:
				}
				continue
			case uintptr(windows.ERROR_IO_PENDING):
			default:
				return
			}

			waitRes, waitErr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if waitErr != nil || waitRes != windows.WAIT_OBJECT_0 {
				// Overlapped NotifyAddrChange is still pending: cancel it before freeing ov.
				_, _, _ = procCancelIPChangeNotify.Call(uintptr(unsafe.Pointer(ov)))
				runtime.KeepAlive(ov)
				return
			}
			runtime.KeepAlive(ov)

			select {
			case out <- struct{}{}:
			default:
			}
		}
	}()

	return out, nil
}
