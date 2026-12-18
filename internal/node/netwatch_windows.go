//go:build windows

package node

import (
	"context"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapiDLL                   = windows.NewLazySystemDLL("iphlpapi.dll")
	procNotifyUnicastIPAddrChange = iphlpapiDLL.NewProc("NotifyUnicastIpAddressChange")
	procNotifyIPInterfaceChange   = iphlpapiDLL.NewProc("NotifyIpInterfaceChange")
	procCancelMibChangeNotify2    = iphlpapiDLL.NewProc("CancelMibChangeNotify2")

	winNetWatchOnce      sync.Once
	winNetWatchCallback  uintptr
	winNetWatchSeq       atomic.Uintptr
	winNetWatchListeners sync.Map // uintptr -> chan struct{}
)

func windowsNetChangeCallback(callerContext, _, _ uintptr) uintptr {
	if v, ok := winNetWatchListeners.Load(callerContext); ok {
		ch := v.(chan struct{})
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return 0
}

type windowsNetChangeSource struct{}

func newOSNetChangeSource() NetChangeSource {
	return &windowsNetChangeSource{}
}

func (s *windowsNetChangeSource) Events(ctx context.Context) (<-chan struct{}, error) {
	if err := procNotifyUnicastIPAddrChange.Find(); err != nil {
		return nil, err
	}
	if err := procNotifyIPInterfaceChange.Find(); err != nil {
		return nil, err
	}
	if err := procCancelMibChangeNotify2.Find(); err != nil {
		return nil, err
	}

	winNetWatchOnce.Do(func() {
		winNetWatchCallback = windows.NewCallback(windowsNetChangeCallback)
	})

	id := winNetWatchSeq.Add(1)
	for id == 0 {
		id = winNetWatchSeq.Add(1)
	}

	out := make(chan struct{}, 1)
	winNetWatchListeners.Store(id, out)

	var addrHandle windows.Handle
	r1, _, _ := procNotifyUnicastIPAddrChange.Call(
		uintptr(windows.AF_UNSPEC),
		winNetWatchCallback,
		id,
		0,
		uintptr(unsafe.Pointer(&addrHandle)),
	)
	if r1 != 0 {
		winNetWatchListeners.Delete(id)
		close(out)
		return nil, windows.Errno(r1)
	}

	var ifaceHandle windows.Handle
	r2, _, _ := procNotifyIPInterfaceChange.Call(
		uintptr(windows.AF_UNSPEC),
		winNetWatchCallback,
		id,
		0,
		uintptr(unsafe.Pointer(&ifaceHandle)),
	)
	if r2 != 0 {
		_, _, _ = procCancelMibChangeNotify2.Call(uintptr(addrHandle))
		winNetWatchListeners.Delete(id)
		close(out)
		return nil, windows.Errno(r2)
	}

	go func() {
		<-ctx.Done()
		// CancelMibChangeNotify2 waits synchronously for any in-flight callback to return.
		_, _, _ = procCancelMibChangeNotify2.Call(uintptr(addrHandle))
		_, _, _ = procCancelMibChangeNotify2.Call(uintptr(ifaceHandle))
		winNetWatchListeners.Delete(id)
		close(out)
	}()

	return out, nil
}
