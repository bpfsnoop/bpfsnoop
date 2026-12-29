// Copyright 2024 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package bpfsnoop

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	flag "github.com/spf13/pflag"

	"github.com/bpfsnoop/bpfsnoop/internal/assert"
	"github.com/bpfsnoop/bpfsnoop/internal/cc"
)

const (
	TracingModeEntry = "entry"
	TracingModeExit  = "exit"

	filterCommLenMax = 16
)

var (
	verbose           bool
	debugLog          bool
	disasmIntelSyntax bool
	modes             []string
	filterArg         []string
	filterBr          []string
	filterPkt         string
	outputPktRetval   bool
	outputArg         []string
	skipTunnel        bool

	outputFlameGraph string

	outputLbr       bool
	outputFuncStack bool
	outputFuncInsns bool
	outputFuncGraph bool
	outputPkt       bool
	filterPid       uint32
	filterComm      string
	kfuncAllKmods   bool
	kfuncKmods      []string
	noColorOutput   bool
	colorfulOutput  bool
	limitEvents     uint

	runDurationThreshold time.Duration

	debugTraceInsnCnt uint

	kernelVmlinuxDir string

	forceProbeReadKernel bool
)

type Flags struct {
	progs  []string
	kfuncs []string
	ktps   []string

	fgraphInclude []string
	fgraphExclude []string
	fgraphExtra   []string
	fgraphDepth   uint
	fgraphProto   bool
	fgraphDebug   bool

	outputFile string

	disasm      bool
	disasmBytes uint

	showFuncProto  bool
	listFuncParams bool

	noVmlinux       bool
	requiredVmlinux bool

	outputHist bool
	histExpr   string

	outputTDigest bool
	tdigestExpr   string

	args []string
}

func ParseFlags() (*Flags, error) {
	return parseFlags(os.Args, flag.ExitOnError)
}

// ParseFlagsArgs parses a fresh CLI configuration for a worker request.
func ParseFlagsArgs(args []string) (*Flags, error) {
	return parseFlags(args, flag.ContinueOnError)
}

func parseFlags(argv []string, handling flag.ErrorHandling) (*Flags, error) {
	var findVmlinux bool
	var mcp bool
	var mcpDaemon bool
	var cliWorker bool
	var detectFeatures bool
	var showTypes []string
	var readDatum []string
	var flags Flags

	f := flag.NewFlagSet("bpfsnoop", handling)
	f.BoolVar(&mcp, "mcp", false, "serve bpfsnoop as an MCP server over stdin/stdout")
	f.BoolVar(&mcpDaemon, "mcp-daemon", false, "run the privileged bpfsnoop MCP daemon")
	f.BoolVar(&cliWorker, "cli-worker", false, "serve CLI requests over stdin/stdout")
	f.StringSliceVarP(&flags.progs, "prog", "p", nil, "bpf prog info for bpfsnoop in format PROG[,PROG,..], PROG: PROGID[:<prog function name, or a match like -k's, e.g. '*' for all its functions, or '*:skb'>], PROGID: <prog ID> or 'i/id:<prog ID>' or 'p/pinned:<pinned file>' or 't/tag:<prog tag>' or 'n/name:<prog full name>' or 'pid:<pid>'; all bpf progs will be traced if '*' is specified")
	f.StringSliceVarP(&flags.kfuncs, "kfunc", "k", nil, "filter kernel functions, '(i)' prefix means insn tracing, '(m)' prefix means kprobe.multi tracing (requires typed arg), '<kfunc>[:<arg>][:<type>]' format")
	f.StringSliceVarP(&flags.ktps, "tracepoint", "t", nil, "filter kernel tracepoints")
	f.BoolVar(&kfuncAllKmods, "kfunc-all-kmods", false, "filter functions in all kernel modules")
	f.StringSliceVar(&kfuncKmods, "kfunc-kmods", nil, "filter functions in specified kernel modules")
	f.StringVarP(&flags.outputFile, "output", "o", "", "output file for the result, default is stdout")
	f.BoolVarP(&flags.disasm, "disasm", "d", false, "disasm bpf prog or kernel function")
	f.UintVarP(&flags.disasmBytes, "disasm-bytes", "B", 0, "disasm bytes of kernel function, 0 to guess it automatically")
	f.BoolVar(&disasmIntelSyntax, "disasm-intel-syntax", false, "use Intel asm syntax for disasm, ATT asm syntax by default")
	f.BoolVarP(&verbose, "verbose", "v", false, "output verbose log")
	f.BoolVarP(&debugLog, "debug-log", "D", false, "output many debug logs")
	f.StringSliceVarP(&modes, "mode", "m", []string{}, "mode of bpfsnoop, exit and/or entry")
	f.BoolVar(&outputLbr, "output-lbr", false, "output LBR perf event")
	f.BoolVar(&outputFuncStack, "output-stack", false, "output function call stack")
	f.StringVar(&outputFlameGraph, "output-flamegraph", "", "output flamegraph fold data")
	f.BoolVar(&outputFuncInsns, "output-insns", false, "output function's insns exec path, same as '(i)' in -k, only works with -k")
	f.BoolVarP(&outputFuncGraph, "output-fgraph", "g", false, "output function call graph, works with -k,-p")
	f.UintVar(&flags.fgraphDepth, "fgraph-max-depth", 5, "maximum depth of function call graph, larger means slower to start bpfsnoop, 5 by default")
	f.StringSliceVar(&flags.fgraphInclude, "fgraph-include", nil, "limited functions in function call graph, empty means all functions, rules are same as -k, '(m)' is not supported here yet")
	f.StringSliceVar(&flags.fgraphExclude, "fgraph-exclude", nil, "exclude functions in function call graph, empty means no exclude, rules are same as -k, '(m)' is not supported here yet")
	f.StringSliceVar(&flags.fgraphExtra, "fgraph-extra", nil, "extra functions in function call graph as depth 1, rules are same as -k, '(m)' is not supported here yet")
	f.BoolVar(&flags.fgraphProto, "fgraph-proto", false, "output function prototype in function call graph, like --show-func-proto")
	f.BoolVar(&flags.fgraphDebug, "fgraph-debug", false, "debug deadlock caused by fgraph")
	f.BoolVar(&outputPkt, "output-pkt", false, "output packet tuple; append '(r)' to select a packet-typed return value")
	f.Uint32Var(&filterPid, "filter-pid", 0, "filter pid for tracing")
	f.StringVar(&filterComm, "filter-comm", "", "filter command for tracing")
	f.StringArrayVar /* accept commas in builtin calls */ (&filterArg, "filter-arg", nil, "filter arguments with a C expression (typed $retval in exit modes). str(x, size) truncates to size - 1 bytes before comparison (size includes NUL)")
	f.StringArrayVar /* use StringArray to accept comma in value */ (&outputArg, "output-arg", nil, "output a C expression such as 'prog->type' or '(int)$retval'. str(x, size) outputs up to size - 1 bytes (size includes NUL)")
	f.StringVar(&filterPkt, "filter-pkt", "", "filter skb/xdp argument with a pcap-filter(7) expression; prefix with '(r)' for a packet-typed return value")
	f.StringSliceVar(&filterBr, "filter-br", []string{"any"}, "filter branch types: any, any_call, any_return, ind_call, abort_tx, in_tx, no_tx, cond, call_stack, ind_jump, call")
	f.UintVar(&limitEvents, "limit-events", 0, "limited number events to output, 0 to output all events")
	f.BoolVar(&flags.showFuncProto, "show-func-proto", false, "show function prototype of -p,-k,-t")
	f.StringSliceVarP(&showTypes, "show-type-proto", "C", nil, "show struct/union/enum prototype like `pahole -C`")
	f.UintVar(&debugTraceInsnCnt, "trace-insn-debug-cnt", 0, "trace insn count for debug")
	f.StringVar(&kernelVmlinuxDir, "kernel-vmlinux", "", "specific kernel vmlinux directory to search vmlinux and modules dbgsym files")
	f.BoolVar(&skipTunnel, "skip-tunnel", false, "skip tunnel (vxlan) header when parsing packet, applied for both --filter-pkt and --output-pkt")
	f.StringArrayVar(&readDatum, "read", nil, "read kernel memory using C expressions. size in str(x, size) includes the terminating NUL")
	f.BoolVar(&detectFeatures, "detect-features", false, "print the detected features, then exit")

	f.BoolVarP(&flags.listFuncParams, "show-func-proto-internal", "S", false, "show function prototype of -p,-k,-t")
	f.UintVarP(&limitEvents, "limit-events-internal", "E", 0, "limited number events to output, 0 to output all events")
	f.BoolVarP(&flags.noVmlinux, "no-vmlinux", "N", false, "do not load vmlinux")
	f.DurationVar(&runDurationThreshold, "duration-threshold", 0, "threshold for run duration, e.g. 1s, 100ms, 0 to disable")
	f.BoolVarP(&forceProbeReadKernel, "force-probe-read-kernel", "P", false, "force reading kernel memory using bpf_probe_read_kernel() helper")
	f.BoolVar(&findVmlinux, "find-vmlinux", false, "find vmlinux file in standard locations and print the path")

	f.MarkHidden("debug-log")
	f.MarkHidden("output-flamegraph")
	f.MarkHidden("show-func-proto-internal")
	f.MarkHidden("limit-events-internal")
	f.MarkHidden("trace-insn-debug-cnt")
	f.MarkHidden("no-vmlinux")
	f.MarkHidden("duration-threshold")
	f.MarkHidden("fgraph-debug")
	f.MarkHidden("force-probe-read-kernel")
	f.MarkHidden("find-vmlinux")
	f.MarkHidden("mcp")
	f.MarkHidden("mcp-daemon")
	f.MarkHidden("cli-worker")

	args, retvalOutput := normalizePacketOutputArgs(argv)
	outputPktRetval = retvalOutput

	err := f.Parse(args)
	if err != nil {
		return nil, fmt.Errorf("failed to parse flags: %w", err)
	}
	flags.args = f.Args()

	if mcp && mcpDaemon {
		return nil, fmt.Errorf("--mcp and --mcp-daemon cannot be used together")
	}
	if cliWorker && (mcp || mcpDaemon) {
		return nil, fmt.Errorf("--cli-worker cannot be used with MCP modes")
	}
	if mcp || mcpDaemon {
		if runMCP == nil {
			fmt.Fprintln(os.Stderr, "bpfsnoop: MCP support is unavailable")
			os.Exit(1)
		}
		if err := runMCP(mcpDaemon); err != nil {
			fmt.Fprintf(os.Stderr, "bpfsnoop: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if cliWorker {
		err := runCLI()
		assert.NoErr(err, "Failed to serve CLI worker: %v")
		os.Exit(0)
	}

	outputFuncStack = outputFuncStack || outputFlameGraph != ""
	noColorOutput = flags.outputFile != "" || !isatty(os.Stdout.Fd())
	colorfulOutput = !noColorOutput
	argFilter, err = prepareFuncArgumentsE(filterArg)
	if err != nil {
		return nil, err
	}
	argOutput, err = prepareFuncArgOutputE(outputArg)
	if err != nil {
		return nil, err
	}
	pktFilter = preparePacketFilter(filterPkt)
	flags.showFuncProto = flags.showFuncProto || flags.listFuncParams

	if kernelVmlinuxDir != "" {
		if fileExists(kernelVmlinuxDir) {
			kernelVmlinuxDir = filepath.Dir(kernelVmlinuxDir)
		} else {
			kernelVmlinuxDir = filepath.Clean(kernelVmlinuxDir)
		}
	}

	if findVmlinux {
		vmlinuxPath, err := FindVmlinux()
		assert.NoErr(err, "Failed to find vmlinux file: %v")
		fmt.Println(vmlinuxPath)
		os.Exit(0)
	}

	if detectFeatures {
		printFeatures()
		os.Exit(0)
	}

	if len(filterComm) >= filterCommLenMax {
		return nil, fmt.Errorf("--filter-comm is too long, only allow max %d chars", filterCommLenMax-1)
	}

	modes = flags.setDefaultModes()

	if e := flags.checkMode(); e != nil {
		return nil, e
	}
	if err := flags.checkKmultiArgAccess(); err != nil {
		return nil, err
	}
	if err := flags.checkMultiExitFilterConflict(); err != nil {
		return nil, err
	}

	if flags.fgraphDepth == 0 {
		return nil, fmt.Errorf("--fgraph-max-depth must be greater than 0")
	}
	if flags.fgraphDepth > 500 {
		return nil, fmt.Errorf("--fgraph-max-depth is larger than limit 500")
	}

	if err := flags.checkFgraphMultiUnsupported(); err != nil {
		return nil, err
	}

	// check histogram
	for _, s := range outputArg {
		if !strings.HasPrefix(s, "hist(") {
			continue
		}
		if flags.outputHist {
			return nil, fmt.Errorf("only one histogram output is allowed")
		}

		flags.outputHist = true
		flags.histExpr = strings.TrimSuffix(strings.TrimPrefix(s, "hist("), ")")
	}

	// check t-digest
	for _, s := range outputArg {
		if !strings.HasPrefix(s, "tdigest(") {
			continue
		}
		if flags.outputTDigest {
			return nil, fmt.Errorf("only one t-digest output is allowed")
		}

		flags.outputTDigest = true
		flags.tdigestExpr = strings.TrimSuffix(strings.TrimPrefix(s, "tdigest("), ")")
	}

	requiredLbr = outputLbr
	for _, s := range flags.kfuncs {
		flags.requiredVmlinux = flags.requiredVmlinux || strings.Contains(s, "(s)")
		requiredLbr = requiredLbr || strings.Contains(s, "(l)")
	}
	for _, s := range flags.ktps {
		flags.requiredVmlinux = flags.requiredVmlinux || strings.Contains(s, "(s)")
	}
	for _, s := range flags.progs {
		flags.requiredVmlinux = flags.requiredVmlinux || strings.Contains(s, "(s)")
		requiredLbr = requiredLbr || strings.Contains(s, "(l)")
	}
	flags.requiredVmlinux = !flags.noVmlinux &&
		(flags.requiredVmlinux || outputFuncStack || outputLbr || requiredLbr)

	if len(showTypes) != 0 {
		showTypeProto(showTypes)
		os.Exit(0)
	}

	if len(readDatum) != 0 {
		readKernelDatum(readDatum, &flags)
		os.Exit(0)
	}

	return &flags, err
}

// normalizePacketOutputArgs preserves the boolean --output-pkt flag while
// allowing its packet-return selector to use the same prefix form as
// --filter-pkt: --output-pkt '(r)'.
func normalizePacketOutputArgs(args []string) ([]string, bool) {
	normalized := make([]string, 0, len(args))
	retval := false
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--output-pkt=(r)":
			retval = true
			normalized = append(normalized, "--output-pkt")
		case args[i] == "--output-pkt" && i+1 < len(args) && args[i+1] == "(r)":
			retval = true
			normalized = append(normalized, args[i])
			i++
		default:
			normalized = append(normalized, args[i])
		}
	}
	return normalized, retval
}

func (f *Flags) ParseProgs() ([]ProgFlag, error) {
	return parseProgsFlag(f.progs)
}

func (f *Flags) multiModeOnly() bool {
	if len(f.kfuncs) == 0 || len(f.progs) != 0 {
		return false
	}
	for _, kf := range f.kfuncs {
		if !strings.Contains(kf, "(m)") {
			return false
		}
	}
	return true
}

func (f *Flags) setDefaultModes() []string {
	if len(modes) != 0 {
		return modes
	}
	if f.multiModeOnly() {
		return []string{TracingModeEntry}
	}
	return []string{TracingModeExit}
}

func (f *Flags) checkMode() error {
	switch len(modes) {
	case 1:
		if !slices.Contains([]string{TracingModeEntry, TracingModeExit}, modes[0]) {
			return fmt.Errorf("invalid mode %q, must be %q and/or %q", modes[0], TracingModeEntry, TracingModeExit)
		}

	case 2:
		for _, m := range modes {
			if !slices.Contains([]string{TracingModeEntry, TracingModeExit}, m) {
				return fmt.Errorf("invalid mode %q, must be %q and/or %q", m, TracingModeEntry, TracingModeExit)
			}
		}

	default:
		return fmt.Errorf("invalid number of modes %d, must be 1 or 2", len(modes))
	}

	return nil
}

func (f *Flags) checkFgraphMultiUnsupported() error {
	for _, k := range f.kfuncs {
		if strings.Contains(k, "(m)") && strings.Contains(k, "(g)") {
			return fmt.Errorf("fgraph does not support '(m)' yet, got kfunc %q", k)
		}
	}

	for _, k := range f.fgraphInclude {
		if strings.Contains(k, "(m)") {
			return fmt.Errorf("--fgraph-include does not support '(m)' yet, got %q", k)
		}
	}

	for _, k := range f.fgraphExclude {
		if strings.Contains(k, "(m)") {
			return fmt.Errorf("--fgraph-exclude does not support '(m)' yet, got %q", k)
		}
	}

	for _, k := range f.fgraphExtra {
		if strings.Contains(k, "(m)") {
			return fmt.Errorf("--fgraph-extra does not support '(m)' yet, got %q", k)
		}
	}

	return nil
}

func hasModeEntry() bool {
	return slices.Contains(modes, TracingModeEntry)
}

func hasModeExit() bool {
	return slices.Contains(modes, TracingModeExit)
}

func (f *Flags) checkKmultiArgAccess() error {
	kfuncs := f.KfuncsMulti()
	if len(kfuncs) == 0 {
		return nil
	}

	kflags, err := parseKfuncFlags(kfuncs)
	if err != nil {
		return err
	}
	argName := kflags[0].argName
	argType := kflags[0].argType
	for _, kf := range kflags[1:] {
		if kf.argName != argName || kf.argType != argType {
			return fmt.Errorf("kprobe.multi targets must use one common typed argument, got %q (%s) and %q (%s)",
				argName, argType, kf.argName, kf.argType)
		}
	}

	for _, arg := range argFilter.args {
		if slices.Contains(arg.vars, cc.RetvalName) {
			return fmt.Errorf("kprobe.multi does not support %s in --filter-arg", cc.RetvalName)
		}
		if len(arg.vars) != 1 || arg.vars[0] != argName {
			return fmt.Errorf("kmulti --filter-arg '%s' must use only trace arg '%s'", arg.expr, argName)
		}
	}
	for _, arg := range argOutput.args {
		if slices.Contains(arg.vars, cc.RetvalName) {
			return fmt.Errorf("kprobe.multi does not support %s in --output-arg", cc.RetvalName)
		}
		if len(arg.vars) != 1 || arg.vars[0] != argName {
			return fmt.Errorf("kmulti --output-arg '%s' must use only trace arg '%s'", arg.expr, argName)
		}
	}

	if pktFilter.retval {
		return fmt.Errorf("kprobe.multi does not support '(r)' in --filter-pkt")
	}
	if outputPktRetval {
		return fmt.Errorf("kprobe.multi does not support '(r)' in --output-pkt")
	}

	return nil
}

func (f *Flags) checkMultiExitFilterConflict() error {
	if len(f.KfuncsMulti()) == 0 {
		return nil
	}
	if !hasModeExit() || hasModeEntry() {
		return nil
	}

	var used []string
	if len(argFilter.args) != 0 {
		used = append(used, "--filter-arg")
	}
	if len(argOutput.args) != 0 {
		used = append(used, "--output-arg")
	}
	if pktFilter.expr != "" {
		used = append(used, "--filter-pkt")
	}
	if outputPkt {
		used = append(used, "--output-pkt")
	}
	if len(used) == 0 {
		return nil
	}

	return fmt.Errorf("exit-only mode with kprobe.multi does not support %s; use -m entry or -m entry,exit",
		strings.Join(used, ", "))
}

func (f *Flags) Kfuncs() []string {
	var kfuncs []string
	for _, kf := range f.kfuncs {
		if !strings.Contains(kf, "(m)") {
			kfuncs = append(kfuncs, kf)
		}
	}
	return kfuncs
}

func (f *Flags) KfuncsMulti() []string {
	var kfuncs []string
	for _, kf := range f.kfuncs {
		if strings.Contains(kf, "(m)") {
			kfuncs = append(kfuncs, kf)
		}
	}
	return kfuncs
}

func (f *Flags) Ktps() []string {
	return f.ktps
}

func (f *Flags) OutputFile() string {
	return f.outputFile
}

func (f *Flags) DumpProg() bool {
	return f.disasm
}

func (f *Flags) Disasm() bool {
	return f.disasm
}

func (f *Flags) OutputLbr() bool {
	return requiredLbr
}

func (f *Flags) BranchTypes() []string {
	return filterBr
}

func (f *Flags) ShowFuncProto() bool {
	return f.showFuncProto
}

func (f *Flags) ShowFgraphProto() bool {
	return f.fgraphProto
}

func (f *Flags) Vmlinux() bool {
	return f.requiredVmlinux
}

func (f *Flags) FgraphMaxDepth() uint {
	return f.fgraphDepth
}
