// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package bpfsnoop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/bpfsnoop/bpfsnoop/internal/assert"
	"github.com/bpfsnoop/bpfsnoop/internal/bpf"
	"github.com/bpfsnoop/bpfsnoop/internal/cc"
	"github.com/bpfsnoop/bpfsnoop/internal/mathx"
)

type BootConfig struct {
	Output         io.Writer
	EventReader    *eventReader
	MaxEvents      uint
	MaxKernelFuncs int
	Ready          func()
	Warning        func(string)
	isEventStream  bool
	reusedObjects  bool
}

// Boot initializes bpfsnoop and runs the operation selected by flags. Tracing
// operations run until their event limit is reached or ctx is cancelled.
func Boot(ctx context.Context, flags *Flags, config BootConfig) error {
	assert.NoErr(initEnv(), "Failed to init env: %v")

	events, readers, err := newEventRingbufReaders()
	assert.NoErr(err, "Failed to create event map and ringbufs: %v")
	defer readers.close()
	defer events.Close()

	return boot(ctx, flags, config, events, readers)
}

func boot(ctx context.Context, flags *Flags, config BootConfig, events *ebpf.Map, readers rbReaders) error {
	if err := PrepareKernelBTF(); err != nil {
		return fmt.Errorf("failed to prepare kernel BTF: %w", err)
	}
	if err := DetectBPFFeatures(); err != nil {
		return fmt.Errorf("failed to detect BPF features: %w", err)
	}

	if flags.Disasm() {
		Disasm(flags)
		return nil
	}
	if flags.ShowFuncProto() {
		ShowFuncProto(flags)
		return nil
	}
	if flags.ShowFgraphProto() {
		ShowFuncGraphProto(flags)
		return nil
	}

	return bootTracing(ctx, flags, config, events, readers)
}

func bootTracing(ctx context.Context, flags *Flags, config BootConfig, events *ebpf.Map, readers rbReaders) (retErr error) {
	var r syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &r); err != nil {
		return fmt.Errorf("failed to get nofile rlimit: %w", err)
	}
	VerboseLog("Current nofile rlimit: curr=%d max=%d", r.Cur, r.Max)

	VerboseLog("Reading /proc/kallsyms ..")
	kallsyms, err := cachedKallsyms()
	if err != nil {
		return fmt.Errorf("failed to read /proc/kallsyms: %w", err)
	}

	progs, err := flags.ParseProgs()
	if err != nil {
		return fmt.Errorf("failed to parse BPF program info: %w", err)
	}

	var (
		bpfMapIDs []cc.BPFMapID
		litStrIDs = make(strLiteralIndex)
	)

	for _, arg := range argFilter.args {
		bpfMapIDs = append(bpfMapIDs, arg.mapIDs...)
		litStrIDs.add(arg.litStrs)
	}
	for _, arg := range argOutput.args {
		bpfMapIDs = append(bpfMapIDs, arg.mapIDs...)
		litStrIDs.add(arg.litStrs)
	}

	bpfMaps, err := openBPFMaps(bpfMapIDs)
	if err != nil {
		return fmt.Errorf("failed to open expression maps: %w", err)
	}
	defer bpfMaps.Close()

	for i := range argFilter.args {
		argFilter.args[i].maps = bpfMaps.maps
		argFilter.args[i].litStrIDs = litStrIDs
	}
	for i := range argOutput.args {
		argOutput.args[i].maps = bpfMaps.maps
		argOutput.args[i].litStrIDs = litStrIDs
	}

	var lbrPerfEvents *LbrPerfEvent
	if flags.OutputLbr() {
		lbrPerfEvents, err = OpenLbrPerfEvent(flags.BranchTypes())
		if err != nil {
			if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) {
				return errors.New("LBR is not supported on the current system")
			}
			return fmt.Errorf("failed to open LBR perf event: %w", err)
		}
		defer lbrPerfEvents.Close()

		if err := ReadLbrNr(kallsyms); err != nil {
			return fmt.Errorf("failed to read LBR depth: %w", err)
		}
	}

	bpfSpec, err := bpf.LoadBpfsnoop()
	if err != nil {
		return fmt.Errorf("failed to load BPF spec: %w", err)
	}
	if err := PatchBPFSessionInsns(bpfSpec); err != nil {
		return fmt.Errorf("failed to patch BPF session instructions: %w", err)
	}

	if err := bpfSpec.Variables["CPU_MASK"].Set(uint32(mathx.Mask(possibleCPUNr))); err != nil {
		return fmt.Errorf("failed to set CPU mask: %w", err)
	}
	if err := ProbeTailcallIssue(bpfSpec); err != nil {
		return fmt.Errorf("failed to probe tail-call support: %w", err)
	}

	defer FlushReadObjs(config.reusedObjects)

	if err := bpfSpec.Variables["PID"].Set(uint32(os.Getpid())); err != nil {
		return fmt.Errorf("failed to set bpfsnoop PID: %w", err)
	}

	maxArg, err := DetectSupportedMaxArg(bpfSpec, kallsyms)
	if err != nil {
		return fmt.Errorf("failed to detect supported function argument count: %w", err)
	}
	DebugLog("Max arg count limits to %d", maxArg)

	kfuncs, err := FindKernelFuncs(flags.Kfuncs(), kallsyms, maxArg)
	if err != nil {
		return fmt.Errorf("failed to find kernel functions: %w", err)
	}
	if config.MaxKernelFuncs > 0 && len(kfuncs) > config.MaxKernelFuncs {
		return fmt.Errorf("fentry/fexit target pattern resolved to %d kernel functions; maximum is %d, use kprobe_multi for an unbounded function set", len(kfuncs), config.MaxKernelFuncs)
	}

	VerboseLog("Detect %d kernel functions traceable ..", len(kfuncs))
	kfuncs, err = DetectTraceable(kfuncs)
	if err != nil {
		return fmt.Errorf("failed to detect traceable kernel functions: %w", err)
	}

	kfuncsMulti, err := FindKernelFuncsMulti(flags.KfuncsMulti(), kallsyms)
	if err != nil {
		return fmt.Errorf("failed to find kernel functions for multi-mode: %w", err)
	}

	tpStarted := time.Now()
	ktps, err := FindKernelTracepoints(flags.Ktps(), kallsyms)
	if err != nil {
		return fmt.Errorf("failed to detect tracepoints: %w", err)
	}
	DebugLog("Detected %d tracepoints cost %s", len(ktps), time.Since(tpStarted))
	MergeTracepointsToKfuncs(ktps, kfuncs)

	var addr2line *Addr2Line
	vmlinux, err := FindVmlinux()
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("failed to find vmlinux: %w", err)
	}
	if errors.Is(err, ErrNotFound) {
		VerboseLog("Dbgsym vmlinux not found")
	}
	if err == nil && flags.Vmlinux() {
		VerboseLog("Found vmlinux: %s", vmlinux)

		textAddr, err := ReadTextAddrFromVmlinux()
		if err != nil {
			return fmt.Errorf("failed to read .text address from vmlinux: %w", err)
		}
		VerboseLog("Creating addr2line from vmlinux ..")
		kaslr := NewKaslr(kallsyms.Stext(), textAddr)
		addr2line, err = NewAddr2Line(vmlinux, kaslr, kallsyms.SysBPF(), kallsyms.Stext())
		if err != nil {
			return fmt.Errorf("failed to create addr2line from vmlinux: %w", err)
		}
	}

	for _, kfunc := range kfuncs {
		if !kfunc.Insn {
			continue
		}
		restore, err := disableKprobeOptimization(kprobeOptimizationPath)
		if err != nil {
			return err
		}
		// Restore only after all tracing attachments have been removed.
		defer func() { retErr = errors.Join(retErr, restore()) }()
		break
	}

	insns, err := NewFuncInsns(kfuncs, kallsyms)
	if err != nil {
		return fmt.Errorf("failed to create function instructions: %w", err)
	}

	VerboseLog("Disassembling bpf progs ..")
	bpfProgs, err := NewBPFProgs(progs, false, false)
	if err != nil {
		return fmt.Errorf("failed to get BPF programs: %w", err)
	}
	defer bpfProgs.Close()

	graphStarted := time.Now()
	graphs, err := FindGraphFuncs(ctx, flags, kfuncs, bpfProgs, kallsyms, maxArg)
	if err != nil {
		return fmt.Errorf("failed to find graph functions: %w", err)
	}
	defer graphs.Close()
	DebugLog("Found %d graph functions/progs cost %s", len(graphs), time.Since(graphStarted))

	if err := ctx.Err(); err != nil {
		if !config.isEventStream {
			log.Print("bpfsnoop is exiting early ..")
		}
		return nil
	}

	if len(graphs) != 0 {
		warning := "funcgraph is possible to crash your kernel, please use it with caution!"
		if config.Warning != nil {
			config.Warning(warning)
		} else {
			WarnLog(warning)
		}
	}
	tracingTargets := bpfProgs.Tracings()
	if len(tracingTargets)+len(kfuncs)+len(insns)+len(graphs)+len(kfuncsMulti) == 0 {
		return errors.New("no tracing target")
	}

	VerboseLog("Tracing bpf progs or kernel functions/tracepoints ..")
	TrimSpec(bpfSpec)
	reusedMaps := PrepareBPFMaps(bpfSpec, events)
	defer CloseBPFMaps(reusedMaps)

	if err := litStrIDs.prepareMaps(bpfSpec, reusedMaps); err != nil {
		return fmt.Errorf("failed to prepare string literal maps: %w", err)
	}

	if !config.isEventStream {
		LogIf(len(kfuncs) > 20, "bpfsnoop is tracing %d kernel functions/tracepoints, this may take a while", len(kfuncs))
		LogIf(len(graphs) > 20, "bpfsnoop is tracing %d graph functions/progs, this may take a while", len(graphs))
	}

	tracingStarted := time.Now()
	tracings, err := NewBPFTracing(bpfSpec, reusedMaps, bpfProgs, kfuncs, insns, graphs, kfuncsMulti)
	if err != nil {
		return fmt.Errorf("failed to trace targets: %w", err)
	}
	DebugLog("Tracing %d tracees costs %s", len(tracings.Progs()), time.Since(tracingStarted))
	defer func() {
		started := time.Now()
		tracings.Close()
		DebugLog("Untracing %d tracees costs %s", len(tracings.Progs()), time.Since(started))
	}()
	if !tracings.HaveTracing() {
		return errors.New("no traceable target")
	}
	if err := bpfProgs.AddProgs(tracings.Progs(), true); err != nil {
		return fmt.Errorf("failed to add bpfsnoop BPF programs: %w", err)
	}

	refreshSymbols := shouldRefreshKallsyms(kfuncs, progs, kfuncsMulti)
	kallsyms, err = kallsymsSnapshot(refreshSymbols)
	if err != nil {
		return fmt.Errorf("failed to reread /proc/kallsyms: %w", err)
	}
	FlushReadObjs(config.reusedObjects)

	if flags.OutputFile() != "" {
		file, err := os.OpenFile(flags.OutputFile(), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return fmt.Errorf("failed to create output file: %w", err)
		}
		defer file.Close()
		config.Output = file
	}

	helpers := &Helpers{
		Flags:     flags,
		Progs:     bpfProgs,
		Addr2line: addr2line,
		Ksyms:     kallsyms,
		Kfuncs:    kfuncs,
		Insns:     insns,
		Graphs:    graphs,
		KfnsMulti: kfuncsMulti,
	}
	reader := config.EventReader
	if reader == nil {
		reader = &eventReader{}
	}
	if err := reader.init(reusedMaps, config.Output, helpers); err != nil {
		return fmt.Errorf("failed to initialize event reader: %w", err)
	}
	defer reader.cleanup()

	if config.reusedObjects {
		// Previous producers and readers have stopped. Discard their records
		// before enabling tracing with this request's target metadata.
		if err := readers.discard(); err != nil {
			return err
		}
	}

	readyData := reusedMaps[".data.ready"]
	if err := readyData.Put(uint32(0), uint32(1)); err != nil {
		return fmt.Errorf("failed to mark bpfsnoop ready: %w", err)
	}
	defer readyData.Put(uint32(0), uint32(0))
	if config.Ready != nil {
		config.Ready()
	}

	if !config.isEventStream {
		DebugLog("bpfsnoop pid is %d", os.Getpid())
		log.Print("bpfsnoop is running..")
		defer log.Print("bpfsnoop is exiting..")
	}

	maxEvents := config.MaxEvents
	if maxEvents == 0 {
		maxEvents = limitEvents
	}
	if err := reader.run(ctx, readers, maxEvents, config.reusedObjects); err != nil && !errors.Is(err, ErrFinished) {
		return fmt.Errorf("bpfsnoop run failed: %w", err)
	}
	return nil
}

func shouldRefreshKallsyms(kfuncs KFuncs, progs []ProgFlag, kmulti []kfuncInfoMulti) bool {
	// Only stack/LBR symbolization needs a fresh snapshot after loading
	// our programs. Graph setup refreshes trampoline symbols
	// separately.
	refreshSymbols := requiredLbr || outputFuncStack
	for _, fn := range kfuncs {
		refreshSymbols = refreshSymbols || fn.Flag.stack || fn.Flag.lbr
	}
	for _, prog := range progs {
		refreshSymbols = refreshSymbols || prog.stack || prog.lbr
	}
	for _, multi := range kmulti {
		for _, fn := range multi.fns {
			refreshSymbols = refreshSymbols || fn.Flag.stack || fn.Flag.lbr
		}
	}

	return refreshSymbols
}

var possibleCPUNr int

func possibleCPU() (int, error) {
	if possibleCPUNr != 0 {
		return possibleCPUNr, nil
	}

	nr, err := ebpf.PossibleCPU()
	if err != nil {
		return nr, err
	}

	possibleCPUNr = nr
	return nr, nil
}

func initEnv() error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("failed to remove rlimit memlock: %w", err)
	}

	_, err := possibleCPU()
	if err != nil {
		return fmt.Errorf("failed to read possible CPU number: %w", err)
	}

	runtime.GOMAXPROCS(2*possibleCPUNr + 2)

	return nil
}
