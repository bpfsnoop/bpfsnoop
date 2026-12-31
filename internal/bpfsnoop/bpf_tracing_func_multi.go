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
var multiSkipPrefixes = []string{
	"arch_cpu_idle",
	"default_idle",
	"rcu_",
	"__ftrace_invalid_address__",
}

func skipMultiSymbol(sym string) bool {
	for _, entry := range multiSkipPrefixes {
		if strings.HasPrefix(sym, entry) {
			return true
		}
	}
	return false
}

type multiGroupKey struct {
	multiMode
	module                string
	argIndex              int
	both, stack, lbr, pkt bool
}

type kfuncMultiGroupInfo struct {
	multiGroupKey
	ids []btf.TypeID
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

type multiGroups map[multiGroupKey]*kfuncMultiGroupInfo

func (groups multiGroups) add(mode multiMode, fn *KFunc) error {
	idx := findMatchedArgIndex(fn)
	flag := fn.Flag
	assert.True(idx >= 0 || flag.argName == "", "Failed to find arg index")

	key := multiGroupKey{
		multiMode: mode, argIndex: idx,
		both: flag.both, stack: flag.stack, lbr: flag.lbr, pkt: flag.pkt,
	}

	var id btf.TypeID
	if mode.tracing {
		// All IDs on a link are resolved against the program's BTF.
		key.module = fn.Ksym.mod
		var err error
		id, err = fn.Btf.TypeID(fn.Func)
		if err != nil {
			return fmt.Errorf("failed to get BTF ID for %s: %w", fn.Name(), err)
		}
	}

	g := groups[key]
	if g == nil {
		g = &kfuncMultiGroupInfo{multiGroupKey: key, fn: fn}
		groups[key] = g
	}
	if mode.tracing {
		g.ids = append(g.ids, id)
	}
	g.fns = append(g.fns, fn.Ksym.name)
	g.k = append(g.k, fn)
	return nil
}

func multiMaps(reusedMaps map[string]*ebpf.Map) map[string]*ebpf.Map {
	m := maps.Clone(reusedMaps)
	delete(m, "bpfsnoop_fgraph_active")
	return m
}

func (t *bpfTracing) traceFuncsMulti(errg *errgroup.Group, reusedMaps map[string]*ebpf.Map, fns []kfuncInfoMulti) error {
	groups := make(multiGroups)
	for _, fn := range fns {
		for _, kf := range fn.fns {
			if err := groups.add(fn.multiMode, kf); err != nil {
				return err
			}
		}
	}

	reusedMaps = multiMaps(reusedMaps)
	for _, g := range groups {
		errg.Go(func() error {
			return t.traceKfuncMulti(reusedMaps, g)
		})
	}

	return nil
}

func (t *bpfTracing) traceKfuncMulti(reusedMaps map[string]*ebpf.Map, g *kfuncMultiGroupInfo) error {
	if g.both && (g.tracing || hasKprobeSession) {
		return t.traceKfuncMultiMode(reusedMaps, g, false, true)
	}

	if g.both {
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
	params := multiParams(fn)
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

	mode := "kprobe.multi"
	if g.tracing {
		if err := spec.Variables["TRACING_MULTI"].Set(true); err != nil {
			return fmt.Errorf("failed to enable tracing.multi: %w", err)
		}
		progSpec.Type = ebpf.Tracing
		if g.module != "" {
			progSpec.AttachTo = g.module + ":"
		}
		switch {
		case sessionMode:
			mode, progSpec.AttachType = "fsession.multi", ebpf.AttachTraceFSessionMulti
		case isExit:
			mode, progSpec.AttachType = "fexit.multi", ebpf.AttachTraceFExitMulti
		default:
			mode, progSpec.AttachType = "fentry.multi", ebpf.AttachTraceFEntryMulti
		}
	} else if sessionMode {
		mode, progSpec.AttachType = "kprobe.session", ebpf.AttachTraceKprobeSession
	} else if isExit {
		mode = "kretprobe.multi"
	}

	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		MapReplacements: reusedMaps,
	})
	if err != nil {
		return fmt.Errorf("failed to create BPF collection for %s: %w", mode, err)
	}
	defer coll.Close()

	prog := coll.Programs[tracingFuncName]
	delete(coll.Programs, tracingFuncName)

	var l link.Link
	switch {
	case g.tracing:
		l, err = link.AttachTracingMulti(link.TracingMultiOptions{
			Program:    prog,
			AttachType: progSpec.AttachType,
			BTFIDs:     g.ids,
		})
	case isExit:
		l, err = link.KretprobeMulti(prog, link.KprobeMultiOptions{Symbols: g.fns})
	default:
		l, err = link.KprobeMulti(prog, link.KprobeMultiOptions{Symbols: g.fns, Session: sessionMode})
	}
	if err != nil {
		_ = prog.Close()
		return fmt.Errorf("failed to attach %s to %v: %w", mode, g.fns, err)
	}

	arg := ""
	if g.argIndex >= 0 {
		arg = fmt.Sprintf("[%d:%s]", g.argIndex, fn.Flag.argName)
	}
	VerboseLog("Tracing(%s) %d kernel functions%s: %v", mode, len(g.fns), arg, g.fns)

	t.llock.Lock()
	t.progs = append(t.progs, prog)
	t.kfns = append(t.kfns, tracingFunc{
		l: l,
		p: prog,
	})
	t.llock.Unlock()

	return nil
}

// The expression compiler indexes parameters by raw argument slot.
// Leave an unnamed slot after each two-slot parameter.
func multiParams(fn *KFunc) []btf.FuncParam {
	params := fn.Func.Type.(*btf.FuncProto).Params
	if len(fn.Prms) == len(params) {
		return params
	}
	slots := make([]btf.FuncParam, len(fn.Prms))
	for i, flags := range fn.Prms {
		if !flags.partOfPrevParam {
			slots[i], params = params[0], params[1:]
		}
	}
	return slots
}

func findMatchedArgIndex(fn *KFunc) int {
	if fn.Flag.argName == "" {
		return -1
	}
	for i, p := range multiParams(fn) {
		if p.Name == fn.Flag.argName {
			return i
		}
	}
	return -1
}
