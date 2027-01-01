// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"testing"
)

func TestNativeWorkerOptions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		q      command
		result []byte
	}{
		{"24 client", command{}, nil},
		{"unchanged web", command{Codec: "av1", NativeVideo: 1}, nil},
		{"unsupported", command{Codec: "vpx", NativeVideo: 2}, nil},
		{"unexpected mode", command{Codec: "h264", NativeVideo: 4}, nil},
		{"compat jpeg", command{NativeVideo: 1, Compat: true}, nil},
		{"native all", command{Codec: "hevc", NativeVideo: 2, Compat: true, Planar: true, NativeAudio: true, NativePad: true, PadSwap: true, Gamepads: 1, SinglePad: true, PadDeadzone: 28}, []byte{0x25, 30, 28}},
		{"auto and audio", command{Codec: "h264", NativeVideo: 1, NativeAudio: true, PadDeadzone: 55}, []byte{0x25, 5, 13}},
		{"only native pad", command{NativePad: true, SinglePad: true, PadDeadzone: 3}, []byte{0x25, 8, 3}},
		{"only audio", command{NativeAudio: true}, []byte{0x25, 4, 13}},
		{"no duplicated controllers", command{NativePad: true, SinglePad: true, Gamepads: 3}, nil},
		{"multiple players", command{NativePad: true, Gamepads: 1}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := []byte{9, 8, 6, 7}
			if got := appendNative(b, tc.q); !bytes.Equal(got, append([]byte{9, 8, 6, 7}, tc.result...)) {
				t.Fatalf("unexpected extension %x", got)
			}
		})
	}
}

func TestNativeLayoutBounds(t *testing.T) {
	for _, tc := range []struct {
		input []byte
		ok    bool
	}{
		{nil, false}, {[]byte{13, 0, 0, 0, 0}, true}, {[]byte{12, 0, 0, 0, 0}, false},
		{[]byte{13, 16, 0, 10, 0}, false}, {[]byte{13, 15, 3, 0, 0}, false},
		{[]byte{13, 0, 1, 101, 0}, false}, {[]byte{13, 0, 1, 100, 1}, false},
		{[]byte{13, 0, 1, 100, 25}, false}, {[]byte{13, 0, 2, 0, 0, 1}, false},
		{[]byte{13, 15, 2, 100, 1, 0, 0, 0, 0, 255, 255, 255, 255}, true},
		{[]byte{13, 15, 2, 99, 1, 255, 254, 0, 10, 0, 1, 0, 9}, true},
		{[]byte{13, 15, 2, 99, 1, 255, 255, 0, 10, 0, 1, 0, 9}, false},
		{[]byte{13, 15, 2, 99, 1, 0, 1, 0, 10, 0, 1, 0, 0}, false},
		{[]byte{13, 15, 2, 99, 1, 0, 1, 0, 10, 0, 1, 255, 253}, false},
	} {
		if got := validLayout(tc.input); got != tc.ok {
			t.Errorf("%x: got %v", tc.input, got)
		}
	}
	for _, n := range []int{24, 25} {
		packet := append([]byte{13, 15, 2, 100, byte(n)}, bytes.Repeat([]byte{0, 0, 0, 0, 0, 3, 0, 3}, n)...)
		if validLayout(packet) != (n == 24) {
			t.Fatal("bad limit", n)
		}
	}
}
