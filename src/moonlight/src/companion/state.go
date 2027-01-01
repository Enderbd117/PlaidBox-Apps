// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"strings"
	"sync"
	"time"
)

// A connection may be reused. A result never is. Neither the WebSocket
// commands nor a configurable path give access to arbitrary D-Bus methods.
type observation uint8

const (
	unknown observation = iota
	changed
	expected
)
const frontWindow = "GUI_activeAppView"
const displayLocale = "GUI_locale"

// Read the UI locale only on session startup or re-entry, independently
// from the foreground guard. No remote request can supply a key. Send only
// the supported UI language to the local page, never the raw response.
func (v *vehicleState) locale(parent context.Context) string {
	if v == nil || v.dial == nil || parent.Err() != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(parent, 350*time.Millisecond)
	defer cancel()
	conn, err := v.dial(ctx)
	if err != nil || conn == nil {
		return ""
	}
	defer conn.close()
	body, err := conn.read(ctx, displayLocale)
	if err != nil || ctx.Err() != nil || len(body) != 2 || body[0] != true {
		return ""
	}
	val, ok := body[1].(string)
	if !ok || len(val) > 48 {
		return ""
	}
	lang, _, _ := strings.Cut(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(val), "_", "-")), "-")
	if lang == "zh" || lang == "en" {
		return lang
	}
	return ""
}

type dataValueBus interface {
	read(context.Context, string) ([]any, error)
	close()
}
type vehicleState struct {
	mu   sync.Mutex
	dial func(context.Context) (dataValueBus, error)
	conn dataValueBus
}

func observe(body []any, want string) observation {
	if len(body) != 2 {
		return unknown
	}
	ok, yes := body[0].(bool)
	value, isText := body[1].(string)
	if !yes || !ok || !isText || value == "" {
		return unknown
	}
	if value == want {
		return expected
	}
	return changed
}
func (v *vehicleState) request(parent context.Context, key string) observation {
	if key != frontWindow {
		return unknown
	}
	const want = windowTitle
	ctx, cancel := context.WithTimeout(parent, 850*time.Millisecond)
	defer cancel()
	v.mu.Lock()
	defer v.mu.Unlock()
	if ctx.Err() != nil {
		return unknown
	}
	if v.conn == nil {
		conn, e := v.dial(ctx)
		if e != nil || conn == nil {
			return unknown
		}
		v.conn = conn
	}
	req, stop := context.WithTimeout(ctx, 650*time.Millisecond)
	defer stop()
	body, e := v.conn.read(req, key)
	if e != nil || req.Err() != nil {
		v.conn.close()
		v.conn = nil
		return unknown
	}
	return observe(body, want)
}
func (v *vehicleState) close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.conn != nil {
		v.conn.close()
		v.conn = nil
	}
}
func (v *vehicleState) view(ctx context.Context) observation { return v.request(ctx, frontWindow) }
