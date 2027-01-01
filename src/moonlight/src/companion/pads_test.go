// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import "testing"

func TestSinglePlayerLaunch(t *testing.T) {
	for mask := 0; mask < 16; mask++ {
		cmd := command{Gamepads: mask}
		if launchPadMask(cmd) != mask {
			t.Fatal("multiplayer changed", mask)
		}
		cmd.SinglePad = true
		expected := 0
		if mask != 0 {
			expected = 1
		}
		if launchPadMask(cmd) != expected {
			t.Fatal("unexpected launch mask", mask)
		}
	}
}

func TestSinglePlayerDispatch(t *testing.T) {
	for _, typ := range []byte{10, 12} {
		for index := 0; index < 4; index++ {
			for mask := 0; mask < 16; mask++ {
				packet := make([]byte, 15)
				packet[0] = typ
				packet[1] = byte(index)
				packet[2] = byte(mask)
				if typ == 12 {
					packet = append(packet, 0, 0, 0, 1)
				}
				if !allowedInput(packet, false) {
					t.Fatal("multi rejected", packet)
				}
				if allowedInput(packet, true) != (index == 0 && mask <= 1) {
					t.Fatal("single dispatch", packet)
				}
			}
		}
	}
	for _, input := range [][]byte{{7}, {5, 65, 1, 0}, {3, 0, 1, 0, 2}} {
		if !allowedInput(input, true) {
			t.Fatal("other inputs rejected", input)
		}
	}
}

func TestPadSampleEnvelope(t *testing.T) {
	p := make([]byte, 19)
	p[0] = 12
	p[2] = 1
	if validInput(p) {
		t.Fatal("zero sample")
	}
	be.PutUint32(p[15:], 0x80000000)
	if validInput(p) {
		t.Fatal("overflow sample")
	}
	be.PutUint32(p[15:], 0x7fffffff)
	if !validInput(p) || validInput(p[:15]) || validInput(append(p, 0)) {
		t.Fatal("wire length")
	}
	p[1] = 4
	if validInput(p) {
		t.Fatal("out of range slot")
	}
	p[1] = 0
	p[2] = 16
	if validInput(p) {
		t.Fatal("out of range mask")
	}
}
