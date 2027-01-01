// SPDX-License-Identifier: AGPL-3.0-or-later
//go:build !linux

package main

import (
	"context"
	"syscall"
)

// Host-side unit tests can still observe established sockets.
func (t *peerTrace) watchSource(context.Context, syscall.RawConn, uint64) {}
