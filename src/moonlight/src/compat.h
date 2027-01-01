// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef void (*compat_output)(char tag, const void *bytes, size_t size);
bool compat_init(compat_output emit, bool hevc, bool planar);
bool compat_decode(const uint8_t *frame, size_t n);
unsigned compat_skipped(void);
void compat_destroy(void);
