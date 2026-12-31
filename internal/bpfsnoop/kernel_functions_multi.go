// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package bpfsnoop

import (
	"fmt"
	"slices"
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
	return !fn.Ksym.duped && len(fn.Prms) <= MAX_BPF_FUNC_ARGS
}

func (fn *KFunc) canAutoTraceMulti() bool {
	if !hasTracingMulti || !fn.glob || fn.IsTp || fn.Insn || fn.Flag.graph || fn.Flag.pkt {
		return false
	}
	if len(argFilter.args) != 0 || len(argOutput.args) != 0 || pktFilter.expr != "" || outputPkt {
		return false
	}
	if skipMultiSymbol(fn.Name()) || !fn.supportsTracingMulti() {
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

	for ip, fn := range fns {
		if skipMultiSymbol(fn.Ksym.name) {
			delete(fns, ip)
			continue
		}
		if hasTracingMulti {
			if !fn.supportsTracingMulti() {
				VerboseLog("Skip unsupported tracing.multi target %s", fn.Name())
				delete(fns, ip)
			}
			continue
		}
		// A kprobe can still capture a selected register argument of a
		// function whose remaining arguments are passed on the stack.
		if len(fn.Prms) > probeSlots {
			if idx := findMatchedArgIndex(fn); idx < 0 || idx >= probeSlots {
				delete(fns, ip)
			}
		}
	}

	if hasTracingMulti {
		fns, err = DetectTraceable(fns)
		if err != nil {
			return nil, fmt.Errorf("failed to detect tracing.multi targets: %w", err)
		}
	} else if len(fns) != 0 {
		available, err := loadAvailableFilterFunctions()
		if err != nil {
			return nil, fmt.Errorf("failed to load kprobe.multi available symbols: %w", err)
		}
		for ip, fn := range fns {
			if _, ok := slices.BinarySearch(available, fn.Ksym.name); !ok {
				DebugLog("Skip unavailable kprobe.multi symbol %s", fn.Ksym.name)
				delete(fns, ip)
			}
		}
	}

	if len(fns) == 0 {
		return nil, nil
	}
	return []kfuncInfoMulti{{
		multiMode: multiMode{tracing: hasTracingMulti, argSlots: limit},
		fns:       fns,
	}}, nil
}
