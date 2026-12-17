// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import "errors"

type rustOffsetsMap interface {
	Put(key, value any) error
	Delete(key any) error
}

// Both operations run under the controller lock, including attachment rollback.
func (c *rustController) retainHyperOffsets(target *rustTarget, attachment rustAttachment, offsets rustOffsetsMap) error {
	key := attachment.executable
	if key.Ino == 0 {
		return errors.New("rust executable identity is unavailable")
	}
	if c.hyperUsers[key] == 0 {
		if err := offsets.Put(key, *attachment.hyper); err != nil {
			return err
		}
	}
	if c.hyperUsers == nil {
		c.hyperUsers = map[BpfExecutableKeyT]uint32{}
	}
	c.hyperUsers[key]++
	target.hyperExecutable = key
	return nil
}

func (c *rustController) releaseHyperOffsets(target *rustTarget, offsets rustOffsetsMap) {
	key := target.hyperExecutable
	if key.Ino == 0 {
		return
	}
	target.hyperExecutable = BpfExecutableKeyT{}
	if c.hyperUsers[key] > 1 {
		c.hyperUsers[key]--
		return
	}
	delete(c.hyperUsers, key)
	if err := offsets.Delete(key); err != nil {
		c.tracer.log.Debug("Removing Rust executable offsets failed", "dev", key.Dev, "ino", key.Ino, "error", err)
	}
}
