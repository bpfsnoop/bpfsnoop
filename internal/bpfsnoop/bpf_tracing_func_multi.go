// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package bpfsnoop

import (
	"bufio"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sync/errgroup"

	"github.com/bpfsnoop/bpfsnoop/internal/assert"
	"github.com/bpfsnoop/bpfsnoop/internal/atomix"
	"github.com/bpfsnoop/bpfsnoop/internal/bpf"
	"github.com/bpfsnoop/bpfsnoop/internal/mathx"
)

// tools/testing/selftests/bpf/trace_helpers.c::skip_entry()
var kprobe_trace_skip_entry = []string{
	"arch_cpu_idle",
	"default_idle",
	"rcu_",
	"__ftrace_invalid_address__",
}

func skipKprobeMultiSymbol(sym string) bool {
	for _, entry := range kprobe_trace_skip_entry {
		if strings.HasPrefix(sym, entry) {
			return true
		}
	}
	return false
}

type multiGroupKey struct {
	argIndex int
	argSlots int
}

type kfuncMultiGroupInfo struct {
	multiGroupKey
	flt string
	fns []string
	k   []*KFunc
	fn  *KFunc
}

var availableFilterFuncsCache = atomix.NewOnce(readAvailableFilterFunctions)

func loadAvailableFilterFunctions() ([]string, error) {
	return availableFilterFuncsCache.Do()
}

func readAvailableFilterFunctions() ([]string, error) {
	var f *os.File
	var err error

	// Linux v6.17+ enforce this new path for tracing functionality.
	f, err = os.Open("/sys/kernel/tracing/available_filter_functions")
	if err != nil {
		f, err = os.Open("/sys/kernel/debug/tracing/available_filter_functions")
		if err != nil {
			return nil, fmt.Errorf("failed to open available_filter_functions: %w", err)
		}
	}
	defer f.Close()

	seen := make(map[string]struct{}, 4096)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		// Usually "<symbol> [module]".
		seen[strings.Fields(line)[0]] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read available_filter_functions: %w", err)
	}

	return slices.Sorted(maps.Keys(seen)), nil
}

func filterKprobeMultiSymbols(symbols, funcs []string) ([]string, []string) {
	keep := make([]string, 0, len(symbols))
	skip := make([]string, 0)
	for _, sym := range symbols {
		if skipKprobeMultiSymbol(sym) {
			skip = append(skip, sym)
			continue
		}

		if _, ok := slices.BinarySearch(funcs, sym); ok {
			keep = append(keep, sym)
		} else {
			skip = append(skip, sym)
		}
	}
	return keep, skip
}

func (t *bpfTracing) traceFuncsMulti(errg *errgroup.Group, reusedMaps map[string]*ebpf.Map, fns []kfuncInfoMulti) error {
	availableFilterFuncs, err := loadAvailableFilterFunctions()
	if err != nil {
		return fmt.Errorf("failed to load kprobe.multi available symbols: %w", err)
	}

	groups := make(map[multiGroupKey]*kfuncMultiGroupInfo)
	for _, fn := range fns {
		for _, kf := range fn.fns {
			idx := findMatchedArgIndex(kf)
			assert.True(idx >= 0 || kf.Flag.argName == "", "Failed to find arg index")
			key := multiGroupKey{argIndex: idx, argSlots: fn.argSlots}
			g, ok := groups[key]
			if !ok {
				g = &kfuncMultiGroupInfo{
					multiGroupKey: key,
					flt:           kf.Flag.fltrExpr,
					fn:            kf,
				}
				groups[key] = g
			}
			g.fns = append(g.fns, kf.Ksym.name)
			g.k = append(g.k, kf)
		}
	}

	reusedMaps = maps.Clone(reusedMaps)
	delete(reusedMaps, "bpfsnoop_fgraph_active")

	for _, g := range groups {
		symbols, skipped := filterKprobeMultiSymbols(g.fns, availableFilterFuncs)
		if len(skipped) != 0 {
			DebugLog("Skip unavailable kprobe.multi symbols: %v for filter [%s]", skipped, g.flt)
		}
		if len(symbols) == 0 {
			VerboseLog("Skipped attaching kprobe.multi, no available symbols for filter [%s]", g.flt)
			continue
		}

		g.fns = symbols
		errg.Go(func() error {
			return t.traceKfuncMulti(reusedMaps, g)
		})
	}

	return nil
}

func (t *bpfTracing) traceKfuncMulti(reusedMaps map[string]*ebpf.Map, g *kfuncMultiGroupInfo) error {
	fn := g.fn
	sessionMode := fn.Flag.both && hasKprobeSession
	if sessionMode {
		return t.traceKfuncMultiMode(reusedMaps, g, false, true)
	}

	if fn.Flag.both {
		if err := t.traceKfuncMultiMode(reusedMaps, g, false, false); err != nil {
			return err
		}
		return t.traceKfuncMultiMode(reusedMaps, g, true, false)
	}

	return t.traceKfuncMultiMode(reusedMaps, g, hasModeExit(), false)
}

func (t *bpfTracing) traceKfuncMultiMode(reusedMaps map[string]*ebpf.Map, g *kfuncMultiGroupInfo, isExit, sessionMode bool) error {
	spec, err := bpf.LoadKmulti()
	if err != nil {
		return fmt.Errorf("failed to load kmulti bpf spec: %w", err)
	}

	updateStrLiteralMaps(spec, reusedMaps)

	if err := updateMapsSpec(spec); err != nil {
		return fmt.Errorf("failed to update maps spec for kmulti: %w", err)
	}

	if err := PatchBPFSessionInsns(spec); err != nil {
		return fmt.Errorf("failed to patch BPF session insns: %w", err)
	}

	if err := spec.Variables["CPU_MASK"].Set(uint32(mathx.Mask(possibleCPUNr))); err != nil {
		return fmt.Errorf("failed to set CPU_MASK for kmulti spec: %w", err)
	}

	if err := spec.Variables["PID"].Set(uint32(os.Getpid())); err != nil {
		return fmt.Errorf("failed to set PID for kmulti spec: %w", err)
	}

	fn := g.fn
	bothEntryExit := fn.Flag.both

	tracingFuncName := "bpfsnoop_kmulti"
	progSpec := spec.Programs[tracingFuncName]
	funcProto := fn.Func.Type.(*btf.FuncProto)
	params := funcProto.Params
	if isExit || pktFilter.expr == "" {
		pktFilter.clear(progSpec)
	}
	if isExit {
		clearFilterArgSubprog(progSpec)
		clearOutputArgSubprog(progSpec)
		clearOutputPktSubprogs(progSpec)
	} else {
		filterMatch, err := argFilter.selectMatch(params, nil, fn.Btf)
		if err != nil {
			return fmt.Errorf("failed to match kmulti arg filter: %w", err)
		}
		fn.Pkt, _ = t.injectPktOutput(progSpec, params, fn.Func.Name, fn.Flag.pkt, false)
		if _, err := t.injectPktFilter(progSpec, params, fn.Func.Name, false, false); err != nil {
			return err
		}
		if err := t.injectArgFilter(progSpec, params, nil, fn.Btf, fn.Func.Name, filterMatch, true); err != nil {
			return err
		}
		args, argDataSize, err := t.injectArgOutput(progSpec, params, nil, fn.Btf, fn.Func.Name, false)
		if err != nil {
			return err
		}
		fn.Args = args
		fn.Data = argDataSize

		for _, f := range g.k {
			f.Pkt = fn.Pkt
			f.Args = fn.Args
			f.Data = fn.Data
			f.Flag = fn.Flag
			f.Flag.funcName = f.Ksym.name
		}
	}

	withRet := sessionMode || isExit
	fnArgsBufSize, err := injectOutputKmultiFnArgs(progSpec, g.argSlots, withRet)
	if err != nil {
		return fmt.Errorf("failed to inject output func args for kmulti: %w", err)
	}

	argEntrySize, argExitSize := 0, 0
	if sessionMode {
		argEntrySize = fnArgsBufSize
		argExitSize = fnArgsBufSize
	} else if isExit {
		argExitSize = fnArgsBufSize
	} else {
		argEntrySize = fnArgsBufSize
	}

	err = setBpfsnoopConfig(spec, traceeConfig{
		funcIP:        0,
		fnArgsNr:      g.argSlots,
		fnArgsBufSz:   fnArgsBufSize,
		argEntrySz:    argEntrySize,
		argExitSz:     argExitSize,
		argDataSz:     fn.Data,
		outputLbr:     fn.Flag.lbr,
		outputStack:   fn.Flag.stack,
		outputPkt:     fn.Pkt,
		insnMode:      false,
		graphMode:     fn.Flag.graph,
		bothEntryExit: bothEntryExit,
		isTp:          false,
		isProg:        false,
		kmultiMode:    true,
		withRet:       withRet,
		session:       sessionMode,
		exitFilter:    false,
		pktRetval:     false,
	})
	if err != nil {
		return fmt.Errorf("failed to set bpfsnoop config: %w", err)
	}

	attachType := ebpf.AttachTraceKprobeMulti
	if sessionMode {
		attachType = ebpf.AttachTraceKprobeSession
	}
	progSpec.AttachType = attachType

	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		MapReplacements: reusedMaps,
	})
	if err != nil {
		return fmt.Errorf("failed to create bpf collection for tracing in multi mode: %w", err)
	}
	defer coll.Close()

	prog := coll.Programs[tracingFuncName]
	delete(coll.Programs, tracingFuncName)

	symbols := g.fns
	opts := link.KprobeMultiOptions{
		Symbols: symbols,
		Session: sessionMode,
	}

	var l link.Link
	if isExit && !sessionMode {
		l, err = link.KretprobeMulti(prog, opts)
	} else {
		l, err = link.KprobeMulti(prog, opts)
	}
	if err != nil {
		_ = prog.Close()
		debugLogIf(sessionMode, "Tracing mode is kprobe.session")
		debugLogIf(!sessionMode && isExit, "Tracing mode is kretprobe.multi")
		debugLogIf(!sessionMode && !isExit, "Tracing mode is kprobe.multi")
		return fmt.Errorf("failed to attach tracing prog to target %v in multi mode (attach type: %s): %w", symbols, attachType, err)
	}

	verboseLogIf(sessionMode, "Tracing(kprobe.session) %d kernel functions[%d:%s]: %v", len(symbols), g.argIndex, fn.Flag.argName, symbols)
	verboseLogIf(!sessionMode && isExit, "Tracing(kretprobe.multi) %d kernel functions[%d:%s]: %v", len(symbols), g.argIndex, fn.Flag.argName, symbols)
	verboseLogIf(!sessionMode && !isExit, "Tracing(kprobe.multi) %d kernel functions[%d:%s]: %v", len(symbols), g.argIndex, fn.Flag.argName, symbols)

	t.llock.Lock()
	t.progs = append(t.progs, prog)
	t.kfns = append(t.kfns, tracingFunc{
		l: l,
		p: prog,
	})
	t.llock.Unlock()

	return nil
}

// findMatchedArgIndex returns the parameter index of the matched argument
// in the function's BTF signature.
func findMatchedArgIndex(fn *KFunc) int {
	funcProto := fn.Func.Type.(*btf.FuncProto)
	for i, p := range funcProto.Params {
		if p.Name == fn.Flag.argName {
			return i
		}
	}
	return -1
}
