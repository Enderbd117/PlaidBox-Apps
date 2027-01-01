// SPDX-License-Identifier: AGPL-3.0-only
//go:build !linux

package main

import (
	"context"
	"errors"
)

func connectDisplay(context.Context) (dataValueBus, error) {
	return nil, errors.New("requires Linux and the vehicle state service")
}
