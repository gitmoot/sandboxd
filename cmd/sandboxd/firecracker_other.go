//go:build !linux

package main

import (
	"context"
	"errors"

	"github.com/gitmoot/sandboxd/internal/vm"
)

func startFirecracker(context.Context, firecrackerFlags, []string, []string, int, int, []vm.Shape) (isolatedDriver, func(context.Context) error, error) {
	return nil, nil, errors.New("the firecracker driver requires Linux with KVM")
}
