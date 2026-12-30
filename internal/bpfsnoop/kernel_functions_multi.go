// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package bpfsnoop

import (
	"fmt"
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

type kfuncInfoMulti struct {
	argSlots int // Fixed number of raw argument slots, excluding the return value.
	fns      KFuncs
}

func FindKernelFuncsMulti(kfuncs []string, ksyms *Kallsyms) ([]kfuncInfoMulti, error) {
	if len(kfuncs) == 0 {
		return nil, nil
	}

	if !hasKprobeMulti {
		return nil, fmt.Errorf("kprobe.multi is not supported")
	}

	argSlots := kprobeMultiArgSlots()
	kmulti := make([]kfuncInfoMulti, 0, len(kfuncs))

	kmods, err := prepareKmods(kfuncs, ksyms)
	if err != nil {
		return nil, err
	}

	for _, kf := range kfuncs {
		fns, err := searchKernelFuncs([]string{kf}, kmods, ksyms, argSlots)
		if err != nil {
			return nil, fmt.Errorf("failed to search kernel functions for '%s': %w", kf, err)
		}

		kmulti = append(kmulti, kfuncInfoMulti{
			argSlots: argSlots,
			fns:      fns,
		})
	}

	return kmulti, nil
}
