// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWindowStateParsing(t *testing.T) {
	for _, c := range []struct {
		src                string
		large, allowed, ok bool
	}{
		{`{Moonlight:{allowsMaximize:true,isMaximized:true}}`, true, true, true},
		{`{Maps:{isMaximized:true},"Moonlight": { "isMaximized":false, "allowsMaximize": true }}`, false, true, true},
		{`{Moonlight:{allowsMaximize:false,isMaximized:false}}`, false, false, true},
		{`{NotMoonlight:{allowsMaximize:true,isMaximized:true}}`, false, false, false},
		{`{Moonlight:{isMaximized:true},Other:{allowsMaximize:true}}`, false, false, false},
		{`{Moonlight:{allowsMaximize:true,isMaximized:1}}`, false, false, false},
		{`{Moonlight:{allowsMaximize:true,isMaximized:true,isMaximized:false}}`, false, false, false},
		{`{Moonlight:{allowsMaximize:true,isMaximized:false},Moonlight:{allowsMaximize:true,isMaximized:true}}`, false, false, false},
	} {
		large, allowed, ok := displaySize([]any{true, c.src})
		if ok != c.ok || ok && (large != c.large || allowed != c.allowed) {
			t.Errorf("bad window result for %q", c.src)
		}
	}
	for _, body := range [][]any{nil, {true}, {true, 42}, {false, "unknown"}, {true, "", 0}} {
		if _, _, ok := displaySize(body); ok {
			t.Error("invalid reply accepted")
		}
	}
}

type sizeBus struct {
	fakeStateBus
	calls      int
	large      bool
	fail       bool
	denied     bool
	foreground string
}

func (b *sizeBus) resizeMoonlight(ctx context.Context, want bool) error {
	if ctx.Err() != nil || b.large == want {
		panic("unexpected set")
	}
	b.calls++
	if b.fail {
		return errors.New("unavailable")
	}
	b.large = want
	return nil
}
func sizeTestDisplay(b *sizeBus) *vehicleState {
	b.result = func(_ context.Context, key string) ([]any, error) {
		switch key {
		case windowStates:
			l := "false"
			if b.large {
				l = "true"
			}
			a := "true"
			if b.denied {
				a = "false"
			}
			return []any{true, "{Moonlight:{allowsMaximize:" + a + ",isMaximized:" + l + "}}"}, nil
		case frontWindow:
			return []any{true, b.foreground}, nil
		default:
			panic("unexpected key")
		}
	}
	return &vehicleState{dial: func(context.Context) (dataValueBus, error) { return b, nil }}
}
func TestWindowRestoresFromActualMode(t *testing.T) {
	ctx := context.Background()
	b := &sizeBus{large: true, foreground: "Moonlight"}
	v := sizeTestDisplay(b)
	if m, ok := v.window(ctx, windowRead); !m || !ok || b.calls != 0 {
		t.Fatal("probe must be read-only")
	}
	for n := 1; n <= 6; n++ {
		if m, ok := v.window(ctx, []windowAction{windowMaximize, windowRestore}[n%2]); !ok || m != (n%2 == 0) || b.calls != n {
			t.Fatal(n, m, ok)
		}
	}
	if b.closed != 7 {
		t.Fatal("connection leaked")
	}
}
func TestWindowDoesNotReverseEarlierSystemResize(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		large  bool
		action windowAction
	}{
		{false, windowRestore}, {true, windowMaximize},
	} {
		b := &sizeBus{large: test.large, foreground: "Moonlight"}
		v := sizeTestDisplay(b)
		for n := 0; n < 3; n++ {
			if m, ok := v.window(ctx, test.action); !ok || m != test.large || b.calls != 0 {
				t.Fatal("same corner tap must never be reversed")
			}
		}
		if _, ok := v.window(ctx, windowAction("unknown")); ok || b.calls != 0 {
			t.Fatal("invalid request")
		}
	}
}
func TestWindowHonorsPlatformAndVisibility(t *testing.T) {
	b := &sizeBus{foreground: "Other"}
	v := sizeTestDisplay(b)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, ok := v.window(ctx, windowMaximize); ok || b.calls != 0 {
		t.Fatal("background mutation")
	}
	b.foreground = "Moonlight"
	b.denied = true
	if _, ok := v.window(ctx, windowMaximize); ok || b.calls != 0 {
		t.Fatal("disabled resize")
	}
	b.denied = false
	b.fail = true
	if _, ok := v.window(ctx, windowMaximize); ok || b.calls != 1 {
		t.Fatal("false success")
	}
	cancel()
	if _, ok := v.window(ctx, windowMaximize); ok || b.calls != 1 {
		t.Fatal("stale operation")
	}
}
func TestWindowMessagesDoNotBlockPCRequests(t *testing.T) {
	var n atomic.Int32
	resume := make(chan struct{})
	entered := make(chan struct{})
	srv := &server{data: storage(t.TempDir()), stopping: context.Background(), visible: foregroundTest, window: func(ctx context.Context, action windowAction) (bool, bool) {
		if action != windowRead {
			if action != windowRestore {
				t.Error("wrong target")
			}
			if n.Add(1) == 1 {
				close(entered)
			}
			select {
			case <-ctx.Done():
				return false, false
			case <-resume:
			}
		}
		return false, true
	}}
	h := httptest.NewServer(http.HandlerFunc(srv.handle))
	defer h.Close()
	ws := dialUI(t, h)
	defer ws.Close()
	expectReady(t, ws)
	send := func(op string) {
		if err := ws.WriteJSON(command{Op: op}); err != nil {
			t.Fatal(err)
		}
	}
	send("window-restore")
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("control not dispatched")
	}
	send("window-restore")
	send("hosts")
	assertType(t, ws, "hosts")
	close(resume)
	if got := assertType(t, ws, "window"); got["ok"] != true || got["toggle"] != true {
		t.Fatal(got)
	}
	send("window-state")
	if got := assertType(t, ws, "window"); got["toggle"] != false || n.Load() != 1 {
		t.Fatal("duplicate resize")
	}
}
