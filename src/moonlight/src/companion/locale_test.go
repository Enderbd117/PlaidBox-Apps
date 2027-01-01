// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestDisplayLanguage(t *testing.T) {
	for _, s := range []struct {
		value []any
		want  string
	}{
		{[]any{true, "zh_CN"}, "zh"}, {[]any{true, "zh-Hant-TW"}, "zh"},
		{[]any{true, "en_US.UTF-8"}, "en"}, {[]any{true, "EN-gb"}, "en"},
		{[]any{false, "en"}, ""}, {[]any{true, 29}, ""}, {[]any{true, "fr_FR"}, ""},
		{[]any{true, "english"}, ""}, {[]any{true, ""}, ""}, {nil, ""}, {[]any{true, "en", "bad"}, ""},
	} {
		b := &fakeStateBus{result: func(ctx context.Context, key string) ([]any, error) {
			until, ok := ctx.Deadline()
			if !ok || time.Until(until) > 350*time.Millisecond || key != "GUI_locale" {
				t.Fatal("invalid locale request", key)
			}
			return s.value, nil
		}}
		v := &vehicleState{dial: func(context.Context) (dataValueBus, error) { return b, nil }}
		if got := v.locale(context.Background()); got != s.want || b.closed != 1 || v.conn != nil {
			t.Fatal(s.value, got, b.closed)
		}
	}
}
func TestLanguageUnavailable(t *testing.T) {
	b := &fakeStateBus{result: func(context.Context, string) ([]any, error) { return nil, errors.New("unavailable") }}
	attempts := 0
	v := &vehicleState{dial: func(context.Context) (dataValueBus, error) { attempts++; return b, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v.locale(ctx) != "" || attempts != 0 {
		t.Fatal("used cancelled session")
	}
	if v.locale(context.Background()) != "" || b.closed != 1 {
		t.Fatal("bad locale fallback")
	}
	if v.request(context.Background(), displayLocale) != unknown {
		t.Fatal("locale influenced foreground")
	}
}
