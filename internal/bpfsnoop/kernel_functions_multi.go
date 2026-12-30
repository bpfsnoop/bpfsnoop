// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package bpfsnoop

import (
	"fmt"
	"slices"

	"github.com/cilium/ebpf/btf"
)

const (
	maxArgsAmd64 = 6
	maxArgsArm64 = 8
)

func kprobeMultiArgSlots() int {
	if onArm64 {
		return maxArgsArm64
	}
	return maxArgsAmd64
}

type multiMode struct {
	tracing  bool
	argSlots int // Number of raw argument slots, excluding the return value.
}

type kfuncInfoMulti struct {
	multiMode
	fns KFuncs
}

func (fn *KFunc) supportsTracingMulti() bool {
	// A union return would invalidate the entire multi link.
	_, union := btf.UnderlyingType(fn.Func.Type.(*btf.FuncProto).Return).(*btf.Union)
	return !union && !fn.Ksym.duped && len(fn.Prms) <= MAX_BPF_FUNC_ARGS
}

func (fn *KFunc) canAutoTraceMulti() bool {
	if !hasTracingMulti || !fn.glob || fn.IsTp || fn.Insn || fn.Flag.graph || fn.Flag.pkt {
		return false
	}
	if len(argFilter.args) != 0 || len(argOutput.args) != 0 || pktFilter.expr != "" || outputPkt {
		return false
	}
	if fn.Btf != getKernelBTF() || fn.Ksym.mod != "" || skipMultiSymbol(fn.Name()) || !fn.supportsTracingMulti() {
		return false
	}

	// Multi events contain raw slots only. Preserve automatic string and
	// numeric pointer reads by keeping these functions on individual links.
	if fn.Ret.IsStr || fn.Ret.IsNumberPtr {
		return false
	}
	for _, p := range fn.Prms {
		if p.IsStr || p.IsNumberPtr {
			return false
		}
	}
	return true
}

func FindKernelFuncsMulti(kfuncs []string, ksyms *Kallsyms) ([]kfuncInfoMulti, error) {
	if len(kfuncs) == 0 {
		return nil, nil
	}

	if !hasTracingMulti && !hasKprobeMulti {
		return nil, fmt.Errorf("neither tracing.multi nor kprobe.multi is supported")
	}

	probeSlots := kprobeMultiArgSlots()
	limit := probeSlots
	if hasTracingMulti {
		limit = MAX_BPF_FUNC_ARGS
	}
	fns, err := FindKernelFuncs(kfuncs, ksyms, limit)
	if err != nil {
		return nil, err
	}

	// A tracing_multi link resolves all IDs against the program's BTF.
	// The current loader targets vmlinux, so keep module functions on kprobes.
	kernel := getKernelBTF()
	tracing, probes := make(KFuncs), make(KFuncs)
	for ip, fn := range fns {
		if skipMultiSymbol(fn.Ksym.name) {
			continue
		}
		if hasTracingMulti && fn.Btf == kernel && fn.Ksym.mod == "" {
			if !fn.supportsTracingMulti() {
				VerboseLog("Skip unsupported tracing.multi target %s", fn.Name())
				continue
			}
			tracing[ip] = fn
			continue
		}
		if !hasKprobeMulti {
			continue
		}
		// A kprobe can still capture a selected register argument of a
		// function whose remaining arguments are passed on the stack.
		if len(fn.Prms) > probeSlots {
			if idx := findMatchedArgIndex(fn); idx < 0 || idx >= probeSlots {
				continue
			}
		}
		probes[ip] = fn
	}

	tracing, err = DetectTraceable(tracing)
	if err != nil {
		return nil, fmt.Errorf("failed to detect tracing.multi targets: %w", err)
	}
	if len(probes) != 0 {
		available, err := loadAvailableFilterFunctions()
		if err != nil {
			return nil, fmt.Errorf("failed to load kprobe.multi available symbols: %w", err)
		}
		for ip, fn := range probes {
			if _, ok := slices.BinarySearch(available, fn.Ksym.name); !ok {
				DebugLog("Skip unavailable kprobe.multi symbol %s", fn.Ksym.name)
				delete(probes, ip)
			}
		}
	}

	var result []kfuncInfoMulti
	if len(tracing) != 0 {
		result = append(result, kfuncInfoMulti{
			multiMode: multiMode{tracing: true, argSlots: MAX_BPF_FUNC_ARGS},
			fns:       tracing,
		})
	}
	if len(probes) != 0 {
		result = append(result, kfuncInfoMulti{
			multiMode: multiMode{argSlots: probeSlots},
			fns:       probes,
		})
	}
	return result, nil
}
