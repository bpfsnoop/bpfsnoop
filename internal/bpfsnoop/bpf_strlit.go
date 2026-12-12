// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package bpfsnoop

import (
	"fmt"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/bpfsnoop/bpfsnoop/internal/cc"
)

const (
	strLitSection    = ".rodata.strlit"
	strLitLenSection = ".rodata.strlit.length"

	strLitVar    = "bpfsnoop_strlit"
	strLitLenVar = "bpfsnoop_strlit_len"
)

// The compiler uses the same first-use indexes for every tracee.
type strLiteralIndex map[string]uint32

func (ids strLiteralIndex) add(literals []string) {
	for _, lit := range literals {
		if _, ok := ids[lit]; !ok {
			ids[lit] = uint32(len(ids))
		}
	}
}

func (ids strLiteralIndex) prepareMaps(spec *ebpf.CollectionSpec, shared map[string]*ebpf.Map) error {
	if len(ids) != 0 {
		data := make([]byte, len(ids)*cc.StrLitSize)
		lengths := make([]byte, len(ids)*4)
		for lit, idx := range ids {
			copy(data[int(idx)*cc.StrLitSize:], lit)
			spec.ByteOrder.PutUint32(lengths[int(idx)*4:], uint32(len(lit)+1))
		}

		for name, value := range map[string][]byte{strLitSection: data, strLitLenSection: lengths} {
			ms := spec.Maps[name].Copy()
			// The ELF describes a one-element placeholder. Supply the entire
			// section before NewMap freezes it, without the placeholder BTF.
			ms.Value = nil
			ms.ValueSize = uint32(len(value))
			ms.Flags |= unix.BPF_F_MMAPABLE
			ms.Contents = []ebpf.MapKV{{Key: uint32(0), Value: value}}
			m, err := ebpf.NewMap(ms)
			if err != nil {
				return fmt.Errorf("create %s: %w", name, err)
			}
			shared[name] = m
		}
	}

	updateStrLiteralMaps(spec, shared)
	return nil
}

func updateStrLiteralMaps(spec *ebpf.CollectionSpec, shared map[string]*ebpf.Map) {
	delete(spec.Variables, strLitVar)
	delete(spec.Variables, strLitLenVar)
	for _, name := range []string{strLitSection, strLitLenSection} {
		if m := shared[name]; m != nil {
			spec.Maps[name].ValueSize = m.ValueSize()
		} else {
			delete(spec.Maps, name)
		}
	}
}
