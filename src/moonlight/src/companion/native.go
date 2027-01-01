// SPDX-License-Identifier: AGPL-3.0-only
package main

// Private pipe extension. Never transmit these settings to Sunshine.
// The browser remains the fallback for unsupported codecs and mappings.
func appendNative(buf []byte, q command) []byte {
	var flags byte
	if (q.Codec == "h264" || q.Codec == "hevc" || q.Codec == "") && (q.NativeVideo == 1 || q.NativeVideo == 2) && (!q.Compat || q.Planar) {
		flags = byte(q.NativeVideo)
	}
	if q.NativeAudio {
		flags |= 4
	}
	if q.NativePad && q.SinglePad && q.Gamepads <= 1 {
		flags |= 8
		if q.PadSwap {
			flags |= 16
		}
	}
	if flags == 0 {
		return buf
	}
	dz := q.PadDeadzone
	if dz < 3 || dz > 32 {
		dz = 13
	}
	return append(buf, 0x25, flags, byte(dz))
}

// A live page provides a lease for this session only. Coordinates are
// unsigned fractions of the already identified client window. The API
// has no device, path, root coordinates or arbitrary window selection.
func validLayout(b []byte) bool {
	if len(b) < 5 || b[0] != 13 || b[1] > 15 || b[2] > 2 || b[3] > 100 || b[4] > 24 || len(b) != 5+int(b[4])*8 {
		return false
	}
	for p := b[5:]; len(p) > 0; p = p[8:] {
		x, y := int(be.Uint16(p)), int(be.Uint16(p[2:]))
		w, h := int(be.Uint16(p[4:])), int(be.Uint16(p[6:]))
		if w < 1 || h < 1 || x+w > 65535 || y+h > 65535 {
			return false
		}
	}
	return true
}
