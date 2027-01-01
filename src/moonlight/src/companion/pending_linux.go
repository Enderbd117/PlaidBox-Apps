// SPDX-License-Identifier: AGPL-3.0-or-later
//go:build linux

package main

import (
	"context"
	"net/netip"
	"syscall"
	"time"
)

// Observe only this diagnostic request's own TCP socket. After a nonblocking
// connect, Linux normally knows the source long before a SYN is acknowledged.
// No duplicate fd, extra connection, UDP probe, route override or ioctl.
func (t *peerTrace) watchSource(ctx context.Context, socket syscall.RawConn, attempt uint64) {
	if t == nil || !t.diagnostic {
		return
	}
	go func() {
		for _, pause := range []time.Duration{12 * time.Millisecond, 60 * time.Millisecond, 240 * time.Millisecond, 800 * time.Millisecond} {
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
			var local netip.Addr
			err := socket.Control(func(fd uintptr) {
				addr, e := syscall.Getsockname(int(fd))
				if e != nil {
					return
				}
				switch sa := addr.(type) {
				case *syscall.SockaddrInet4:
					local = netip.AddrFrom4(sa.Addr)
				case *syscall.SockaddrInet6:
					local = netip.AddrFrom16(sa.Addr).Unmap()
				}
			})
			if err != nil {
				return
			}
			if local.IsValid() && !local.IsUnspecified() {
				t.recordSource(attempt, local.String())
				return
			}
		}
	}()
}
