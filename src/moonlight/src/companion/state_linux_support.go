// SPDX-License-Identifier: AGPL-3.0-only
//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/godbus/dbus/v5"
)

type centerDisplayBus struct {
	bus    *dbus.Conn
	socket *net.UnixConn
}

func connectDisplay(ctx context.Context) (dataValueBus, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/dbus/system_bus_socket")
	if err != nil {
		return nil, err
	}
	unix, ok := raw.(*net.UnixConn)
	until, bounded := ctx.Deadline()
	if !ok || !bounded || unix.SetDeadline(until) != nil {
		raw.Close()
		return nil, errors.New("local state unavailable")
	}
	bus, err := dbus.ConnectUnix(unix, dbus.WithAuth(dbus.AuthExternal(strconv.Itoa(os.Getuid()))))
	if err != nil {
		raw.Close()
		return nil, err
	}
	if err = unix.SetDeadline(time.Time{}); err != nil || ctx.Err() != nil {
		bus.Close()
		return nil, errors.New("local state connection timed out")
	}
	return &centerDisplayBus{bus, unix}, nil
}
func (c *centerDisplayBus) read(ctx context.Context, key string) ([]any, error) {
	if key != frontWindow && key != displayLocale && key != windowStates {
		return nil, errors.New("unsupported query")
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || c.socket.SetWriteDeadline(deadline) != nil {
		return nil, errors.New("local state unavailable")
	}
	obj := c.bus.Object("com.tesla.CenterDisplay", dbus.ObjectPath("/LocalDataValue"))
	call := obj.CallWithContext(ctx, "com.tesla.LocalDataValue.DataGetValueRequest", 0, key)
	_ = c.socket.SetWriteDeadline(time.Time{})
	return call.Body, call.Err
}
func (c *centerDisplayBus) close() { _ = c.bus.Close() }

func (c *centerDisplayBus) resizeMoonlight(ctx context.Context, large bool) error {
	deadline, bounded := ctx.Deadline()
	if !bounded || ctx.Err() != nil || c.socket.SetWriteDeadline(deadline) != nil {
		return errors.New("display unavailable")
	}
	defer c.socket.SetWriteDeadline(time.Time{})
	obj := c.bus.Object("com.tesla.CenterDisplayDbus", dbus.ObjectPath("/CenterDisplayDbus"))
	return obj.CallWithContext(ctx, "com.tesla.CenterDisplayDbus.maximizeAppWindow", dbus.FlagNoAutoStart, windowTitle, large).Err
}
