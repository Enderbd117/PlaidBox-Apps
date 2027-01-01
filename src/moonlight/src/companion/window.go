// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"regexp"
	"strings"
	"time"
)

const windowStates = "GUI_appWindowStates"
const windowTitle = "Moonlight"

// Intent is explicit. QtCar can process the same corner touch before the
// browser click. Inverting the new state would immediately undo that resize.
type windowAction string

const (
	windowRead     windowAction = "window-state"
	windowRestore  windowAction = "window-restore"
	windowMaximize windowAction = "window-maximize"
)

// QtCar reports e.g. {Moonlight:{allowsMaximize:true,isMaximized:false}}.
// Read only our entry. Do not expose the names or states of other apps.
var ownWindow = regexp.MustCompile(`(?:^|[,{])\s*"?Moonlight"?\s*:\s*\{([^{}]*)\}`)

func displaySize(body []any) (maximized, allowed, ok bool) {
	if len(body) != 2 || body[0] != true {
		return
	}
	text, valid := body[1].(string)
	if !valid || len(text) > 16384 {
		return
	}
	matches := ownWindow.FindAllStringSubmatch(text, 2)
	if len(matches) != 1 {
		return
	}
	var known, permitted bool
	for _, item := range strings.Split(matches[0][1], ",") {
		k, v, has := strings.Cut(item, ":")
		if !has {
			continue
		}
		k = strings.Trim(strings.TrimSpace(k), "\"")
		v = strings.TrimSpace(v)
		switch k {
		case "isMaximized":
			if known || v != "true" && v != "false" {
				return false, false, false
			}
			maximized, known = v == "true", true
		case "allowsMaximize":
			if permitted || v != "true" && v != "false" {
				return false, false, false
			}
			allowed, permitted = v == "true", true
		}
	}
	return maximized, allowed, known && permitted
}

type windowResizer interface {
	resizeMoonlight(context.Context, bool) error
}

// Short-lived, separate connection. A UI resize must not hold up the
// foreground guard, the input reader, the movie or an in-flight PC request.
func (v *vehicleState) window(parent context.Context, action windowAction) (bool, bool) {
	if action != windowRead && action != windowRestore && action != windowMaximize {
		return false, false
	}
	if v == nil || v.dial == nil || parent.Err() != nil {
		return false, false
	}
	ctx, cancel := context.WithTimeout(parent, 1450*time.Millisecond)
	defer cancel()
	link, err := v.dial(ctx)
	if err != nil || link == nil {
		return false, false
	}
	defer link.close()
	size := func() (bool, bool, bool) {
		raw, err := link.read(ctx, windowStates)
		if err != nil || ctx.Err() != nil {
			return false, false, false
		}
		return displaySize(raw)
	}
	current, allowed, ok := size()
	if !ok || action == windowRead {
		return current, ok
	}
	target, canResize := link.(windowResizer)
	if !canResize || !allowed {
		return current, false
	}
	view, err := link.read(ctx, frontWindow)
	if err != nil || observe(view, windowTitle) != expected || ctx.Err() != nil {
		return current, false
	}
	want := action == windowMaximize
	if current == want {
		return current, true
	}
	// This is the only mutation. There is no client-selected app, method,
	// path, absolute geometry, or writable vehicle data value.
	if target.resizeMoonlight(ctx, want) != nil {
		return current, false
	}
	// A successful method return alone does not prove that the UI changed.
	tick := time.NewTicker(65 * time.Millisecond)
	defer tick.Stop()
	for {
		if next, _, valid := size(); valid && next == want {
			return next, true
		}
		select {
		case <-ctx.Done():
			return current, false
		case <-tick.C:
		}
	}
}

// One operation at a time. Ignore a duplicate tap until the previous
// resize has finished, even if the browser has not yet received its reply.
func (s *session) windowLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case action := <-s.windowWork:
			change := action != windowRead
			if s.revoked.Load() || ctx.Err() != nil {
				return
			}
			var maximized, ok bool
			if s.srv.window != nil {
				maximized, ok = s.srv.window(ctx, action)
			}
			if ctx.Err() != nil || s.revoked.Load() {
				return
			}
			if change {
				s.sizing.Store(false)
			}
			if s.emit(event{"type": "window", "toggle": change, "ok": ok, "maximized": maximized}) != nil {
				return
			}
		}
	}
}
