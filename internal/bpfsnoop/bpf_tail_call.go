// Copyright 2025 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package bpfsnoop

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/bpfsnoop/bpfsnoop/internal/bpf"
)

var tailcallInfo TailcallInfo

type TailcallInfo struct {
	detected                                    bool
	supportTailcallInBpf2bpf                    bool
	fixedTailcallInfiniteLoopCausedByTrampoline bool
}

func isTailcallReachable(insns []byte) bool {
	offset := 5
	u32 := binary.NativeEndian.Uint32(insns[:4])
	if isEndbrInsn(u32) {
		offset += 4
	}
	if len(insns) < offset+3 {
		return false
	}

	var tailcallReachable bool
	tailcallReachable = tailcallReachable || bytes.Equal(insns[offset:offset+2], []byte{0x31, 0xc0})       /* xor eax, eax */
	tailcallReachable = tailcallReachable || bytes.Equal(insns[offset:offset+3], []byte{0x48, 0x31, 0xc0}) /* xor rax, rax */

	return tailcallReachable
}

func tailcallTrampolineAddr(insns []byte, addr uintptr) (uintptr, error) {
	if insns[0] != 0xe8 /* callq */ && insns[0] != 0xe9 /* jmpq */ {
		return 0, fmt.Errorf("expected rel32 trampoline branch at %#x, got % x", addr, insns)
	}

	// x86 rel32 displacements are signed, including when the trampoline is
	// allocated below the JIT program. Zero extension would read 4 GiB too high.
	offset := int32(binary.LittleEndian.Uint32(insns[1:5]))
	return uintptr(int64(addr) + 5 + int64(offset)), nil
}

func probeTailcallInfo(prog *ebpf.Program) (TailcallInfo, error) {
	var info TailcallInfo

	pinfo, err := prog.Info()
	if err != nil {
		return info, fmt.Errorf("failed to get program info: %w", err)
	}

	jitedKsyms, _ := pinfo.JitedKsymAddrs()
	jitedInsns, _ := pinfo.JitedInsns()
	if len(jitedInsns) == 0 {
		return info, nil
	}

	kaddr := jitedKsyms[0]
	jinsns := jitedInsns
	u32 := binary.NativeEndian.Uint32(jinsns[:4])
	if isEndbrInsn(u32) {
		jinsns = jinsns[4:]
		kaddr += 4
	}

	haveTrampolineJmpMode(jinsns)
	if !isTailcallReachable(jinsns) {
		return info, nil
	}

	kaddrTramp, err := tailcallTrampolineAddr(jinsns, kaddr)
	if err != nil {
		return info, err
	}

	data, err := readKernel(uint64(kaddrTramp), 64)
	if err != nil {
		return info, fmt.Errorf("failed to read kernel memory from %#x: %w", kaddrTramp, err)
	}
	if len(data) == 0 {
		return info, fmt.Errorf("failed to read kernel memory from %#x: no data", kaddrTramp)
	}

	info.fixedTailcallInfiniteLoopCausedByTrampoline = savesTailcallCounter(data)
	return info, nil
}

// The x86 trampoline saves the incoming tail_call_cnt_ptr immediately after
// allocating the frame. Later stores of RAX can hold unrelated values.
func savesTailcallCounter(code []byte) bool {
	// Skip optional ENDBR and call-depth accounting before the frame setup.
	_, code, ok := bytes.Cut(code, []byte{0x55, 0x48, 0x89, 0xe5})
	if !ok {
		return false
	}

	switch {
	case len(code) >= 4 && bytes.HasPrefix(code, []byte{0x48, 0x83, 0xec}): // sub rsp, imm8
		code = code[4:]
	case len(code) >= 7 && bytes.HasPrefix(code, []byte{0x48, 0x81, 0xec}): // sub rsp, imm32
		code = code[7:]
	default:
		return false
	}

	// 2b5dcb31a19a used push rax. 9f9c30435ca9 switched to
	// mov [rbp - tcc_off], rax with an 8- or 32-bit displacement.
	switch {
	case bytes.HasPrefix(code, []byte{0x50}):
		return true
	case len(code) >= 4 && bytes.HasPrefix(code, []byte{0x48, 0x89, 0x45}):
		return int8(code[3]) < 0
	case len(code) >= 7 && bytes.HasPrefix(code, []byte{0x48, 0x89, 0x85}):
		return int32(binary.LittleEndian.Uint32(code[3:])) < 0
	}
	return false
}

func ProbeTailcallIssue(spec *ebpf.CollectionSpec) (retErr error) {
	if tailcallInfo.detected {
		return nil
	}
	defer func() { tailcallInfo.detected = retErr == nil }()

	tailcallSpec, err := bpf.LoadTailcall()
	if err != nil {
		return fmt.Errorf("failed to load tailcall bpf spec: %w", err)
	}

	tailcallSpec.Programs["entry"].AttachTo = bpfFentryTest1
	tcColl, err := ebpf.NewCollection(tailcallSpec)
	if err != nil {
		if errors.Is(err, unix.EINVAL) &&
			strings.Contains(err.Error(), "tail_calls are not allowed in programs with bpf-to-bpf calls") {
			// It will return -EINVAL from kernel. Please check:
			// https://elixir.bootlin.com/linux/v5.9/source/kernel/bpf/verifier.c#L4255
			return nil
		}
		return fmt.Errorf("failed to create tailcall collection: %w", err)
	}
	defer tcColl.Close()

	if runtime.GOARCH == archARM64 {
		tailcallInfo.supportTailcallInBpf2bpf = true
		// ARM64 kernel does not have tailcall infinite loop issue caused by
		// trampoline.
		tailcallInfo.fixedTailcallInfiniteLoopCausedByTrampoline = true
		return nil
	}

	tcProgName := "entry"
	tcProg := tcColl.Programs[tcProgName]

	spec = spec.Copy()
	reusedMaps := PrepareBPFMaps(spec, nil)
	defer CloseBPFMaps(reusedMaps)

	prog := spec.Programs[TracingProgName()]
	pktFilter.clear(prog)
	pktOutput.clear(prog)
	clearOutputArgSubprog(prog)
	clearFilterArgSubprog(prog)

	attachType := ebpf.AttachTraceFExit
	prog.AttachTarget = tcProg
	prog.AttachTo = tcProgName
	prog.AttachType = attachType

	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		MapReplacements: reusedMaps,
	})
	if err != nil {
		return fmt.Errorf("failed to create tailcall detection bpf collection: %w", err)
	}
	defer coll.Close()

	l, err := link.AttachTracing(link.TracingOptions{
		Program:    coll.Programs[TracingProgName()],
		AttachType: attachType,
	})
	if err != nil {
		return fmt.Errorf("failed to %s bpf prog: %w", TracingProgName(), err)
	}
	defer l.Close()

	info, err := probeTailcallInfo(tcProg)
	if err != nil {
		return fmt.Errorf("failed to probe tailcall info: %w", err)
	}

	WarnLogIf(!info.fixedTailcallInfiniteLoopCausedByTrampoline,
		"Current kernel has tailcall infinite loop issue caused by trampoline")
	DebugLog("Tailcall info: tailcall-in-bpf2bpf=%t, fixedTailcallInfiniteLoopCausedByTrampoline=%t",
		true, info.fixedTailcallInfiniteLoopCausedByTrampoline)

	tailcallInfo = info
	tailcallInfo.supportTailcallInBpf2bpf = true

	return nil
}

func haveTailcallInfiniteLoopIssue() bool {
	return tailcallInfo.supportTailcallInBpf2bpf &&
		!tailcallInfo.fixedTailcallInfiniteLoopCausedByTrampoline
}
