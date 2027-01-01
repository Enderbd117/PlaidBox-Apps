// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestOnlyForegroundIsRead(t *testing.T) {
	b := &fakeStateBus{result: func(ctx context.Context, key string) ([]any, error) {
		if key != "GUI_activeAppView" {
			t.Errorf("unexpected data value %s", key)
		}
		return []any{true, "Moonlight"}, nil
	}}
	v := &vehicleState{dial: func(context.Context) (dataValueBus, error) { return b, nil }}
	defer v.close()
	if v.request(context.Background(), "VAPI_shiftState") != unknown || v.view(context.Background()) != expected {
		t.Fatal("unexpected query")
	}
}
func TestForegroundNeedsPositiveReply(t *testing.T) {
	for _, test := range []struct {
		body   []any
		reason string
	}{
		{[]any{true, "Moonlight"}, ""},
		{[]any{true, "Browser"}, "inactive"},
		{nil, "view-unknown"},
		{[]any{true, true}, "view-unknown"},
		{[]any{true, ""}, "view-unknown"},
		{[]any{true, "Moonlight", "Home"}, "view-unknown"},
		{[]any{false, "Moonlight"}, "view-unknown"},
	} {
		srv := &server{visible: func(context.Context) observation { return observe(test.body, "Moonlight") }}
		if got := srv.viewBlock(context.Background()); got != test.reason {
			t.Fatalf("wanted %q, got %q", test.reason, got)
		}
	}
	if (&server{}).viewBlock(context.Background()) != "view-unknown" {
		t.Fatal("missing state was accepted")
	}
}

type fakeStateBus struct {
	result func(context.Context, string) ([]any, error)
	closed int
}

func (b *fakeStateBus) read(ctx context.Context, key string) ([]any, error) {
	return b.result(ctx, key)
}
func (b *fakeStateBus) close() { b.closed++ }
func TestStateNeverReusesPermission(t *testing.T) {
	attempts, requests := 0, 0
	b := &fakeStateBus{result: func(ctx context.Context, key string) ([]any, error) {
		requests++
		switch requests {
		case 1:
			return []any{true, "Moonlight"}, nil
		case 2:
			if key != frontWindow {
				t.Fatal("bad key")
			}
			return []any{true, "Moonlight"}, nil
		case 3:
			return []any{false, "Moonlight"}, nil
		case 4:
			return []any{true, "Moonlight"}, errors.New("no reply")
		case 5:
			return []any{true, "Other"}, nil
		default:
			return []any{true, "Moonlight"}, nil
		}
	}}
	v := &vehicleState{dial: func(context.Context) (dataValueBus, error) { attempts++; return b, nil }}
	ctx := context.Background()
	if v.view(ctx) != expected || v.view(ctx) != expected || v.view(ctx) != unknown || v.view(ctx) != unknown || b.closed != 1 {
		t.Fatal("failure must revoke access")
	}
	if attempts != 1 || v.view(ctx) != changed || attempts != 2 || v.view(ctx) != expected {
		t.Fatal("reconnect must revalidate")
	}
	if v.request(ctx, "unsupported") != unknown || requests != 6 {
		t.Fatal("unexpected access")
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if v.view(canceled) != unknown || requests != 6 {
		t.Fatal("canceled context accepted")
	}
	v.close()
	v.close()
	if b.closed != 2 {
		t.Fatal("leaked state connection")
	}
}
func TestStateDialFailureAndTimeout(t *testing.T) {
	v := &vehicleState{dial: func(context.Context) (dataValueBus, error) { return nil, errors.New("bus unavailable") }}
	if v.view(context.Background()) != unknown {
		t.Fatal("missing service accepted")
	}
	b := &fakeStateBus{result: func(ctx context.Context, key string) ([]any, error) {
		<-ctx.Done()
		return []any{true, "Moonlight"}, nil
	}}
	v.dial = func(context.Context) (dataValueBus, error) { return b, nil }
	timeout, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if v.view(timeout) != unknown || v.conn != nil || b.closed != 1 {
		t.Fatal("late permission accepted")
	}
}
func TestStateConcurrentPolling(t *testing.T) {
	seen := 0
	b := &fakeStateBus{result: func(ctx context.Context, key string) ([]any, error) {
		seen++
		if key != frontWindow {
			t.Errorf("unexpected key %q", key)
		}
		return []any{true, "Moonlight"}, nil
	}}
	dials := 0
	v := &vehicleState{dial: func(context.Context) (dataValueBus, error) { dials++; return b, nil }}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if v.view(context.Background()) != expected {
				t.Error("unexpected query error")
			}
		}()
	}
	wg.Wait()
	v.close()
	if dials != 1 || seen != 32 || b.closed != 1 {
		t.Fatal("expected one connection for independent requests")
	}
}
