// Copyright 2025 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package bpfsnoop

import (
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/Asphaltt/mybtf"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/bpfsnoop/bpfsnoop/internal/btfx"
	"github.com/bpfsnoop/bpfsnoop/internal/cc"
)

const (
	outputArgRegArgs = asm.R9
	outputArgRegBuff = asm.R8

	outputArgStub      = "output_arg"
	outputArgLabelExit = "__output_arg_fail"

	argOutputStackOff = 16
)

var argOutput argDataOutput

type funcArgumentOutput struct {
	expr  string
	t     btf.Type
	mem   *btf.Member
	insn  asm.Instructions
	arena *cc.ArenaInfo // arena of the traced prog, nil if none

	size         int
	trueDataSize int

	vars   []string
	maps   map[cc.BPFMapID]cc.BPFMap
	mapIDs []cc.BPFMapID

	isNumPtr bool
	isStr    bool
	isDeref  bool
	isBuf    bool
	isString bool
	isPkt    bool
	pktType  string
	isAddr   bool
	addrType string
	isPort   bool
	portType string
	isSlice  bool
	isHex    bool
	isArena  bool
	isInt    bool
	intType  string
	isHist   bool
	isTDig   bool
}

type argDataOutput struct {
	args []funcArgumentOutput

	labelCnt int
}

func prepareArgOutput(expr string) (funcArgumentOutput, error) {
	var arg funcArgumentOutput
	arg.expr = strings.TrimSpace(expr)

	analysis, err := cc.AnalyzeOutputExpr(arg.expr)
	if err != nil {
		return arg, fmt.Errorf("failed to analyze expr '%s': %w", arg.expr, err)
	}

	arg.vars = analysis.Vars
	arg.mapIDs = analysis.Maps
	if len(arg.vars) == 0 && len(analysis.Maps) == 0 {
		return arg, fmt.Errorf("'%s' has no var names", arg.expr)
	}

	return arg, nil
}

func prepareFuncArgOutput(exprs []string) argDataOutput {
	output, err := prepareFuncArgOutputE(exprs)
	if err != nil {
		log.Fatalf("failed to prepare arg output: %v", err)
	}
	return output
}

func prepareFuncArgOutputE(exprs []string) (argDataOutput, error) {
	var arg argDataOutput
	arg.args = make([]funcArgumentOutput, 0, len(exprs))

	for _, expr := range exprs {
		a, err := prepareArgOutput(expr)
		if err != nil {
			return argDataOutput{}, err
		}

		arg.args = append(arg.args, a)
	}

	return arg, nil
}

func (arg *funcArgumentOutput) emit(insns ...asm.Instruction) {
	arg.insn = append(arg.insn, insns...)
}

func (arg *funcArgumentOutput) genDerefInsns(res *cc.EvalResult, offset, size int, labelExit string) (int, error) {
	res.LabelUsed = true

	arg.emit(
		asm.JEq.Imm(res.Reg, 0, labelExit),
	)

	if res.Reg != asm.R3 {
		arg.emit(
			asm.Mov.Reg(asm.R3, res.Reg),
		)
	}
	if res.Arena {
		arg.emit(cc.ArenaTranslate(arg.arena)...)
	}

	if offset != 0 {
		arg.emit(
			asm.Mov.Imm(asm.R2, int32(size)),
			asm.Mov.Reg(asm.R1, outputArgRegBuff),
			asm.Add.Imm(asm.R1, int32(offset)),
			asm.FnProbeReadKernel.Call(),
		)
	} else {
		arg.emit(
			asm.Mov.Imm(asm.R2, int32(size)),
			asm.Mov.Reg(asm.R1, outputArgRegBuff),
			asm.FnProbeReadKernel.Call(),
		)
	}

	return offset + size, nil
}

func (arg *funcArgumentOutput) genBufInsns(res *cc.EvalResult, offset, size int, labelExit string) (int, error) {
	res.LabelUsed = true

	arg.emit(
		asm.JEq.Imm(res.Reg, 0, labelExit),
	)

	if res.Off != 0 {
		arg.emit(
			asm.Add.Imm(res.Reg, int32(res.Off)),
		)
	}

	if res.Reg != asm.R3 {
		arg.emit(
			asm.Mov.Reg(asm.R3, res.Reg),
		)
	}
	if res.Arena {
		arg.emit(cc.ArenaTranslate(arg.arena)...)
	}

	probeReadFn := asm.FnProbeReadKernel
	if arg.isString {
		probeReadFn = asm.FnProbeReadKernelStr
	}
	if offset != 0 {
		arg.emit(
			asm.Mov.Imm(asm.R2, int32(res.Size)),
			asm.Mov.Reg(asm.R1, outputArgRegBuff),
			asm.Add.Imm(asm.R1, int32(offset)),
			probeReadFn.Call(),
		)
	} else {
		arg.emit(
			asm.Mov.Imm(asm.R2, int32(res.Size)),
			asm.Mov.Reg(asm.R1, outputArgRegBuff),
			probeReadFn.Call(),
		)
	}

	return offset + res.Size, nil
}

func (arg *funcArgumentOutput) genDefaultInsns(res *cc.EvalResult, offset, size int, labelExit string) (int, error) {
	if !arg.isStr && (size == 0 || size > 8 || (res.Mem != nil && res.Mem.BitfieldSize > 64)) {
		return 0, fmt.Errorf("invalid size of btf type %v: %d", res.Btf, size)
	}

	if !arg.isStr {
		arg.emit(
			asm.StoreMem(outputArgRegBuff, int16(offset), res.Reg, asm.DWord),
		)
		offset += 8

		if arg.isNumPtr {
			if res.Reg != asm.R3 {
				arg.emit(
					asm.Mov.Reg(asm.R3, res.Reg),
				)
			}
			// Before the null check, whose offset counts the insns below.
			// The translation keeps 0 as is.
			if res.Arena {
				arg.emit(cc.ArenaTranslate(arg.arena)...)
			}

			arg.emit(
				cc.JmpOff(asm.JEq, asm.R3, 0, 5),
				asm.Mov.Imm(asm.R2, 8),
				asm.Mov.Reg(asm.R1, outputArgRegBuff),
				asm.Add.Imm(asm.R1, int32(offset)),
				asm.FnProbeReadKernel.Call(),
				cc.Ja(1),
				asm.StoreMem(outputArgRegBuff, int16(offset), asm.R3, asm.DWord),
			)

			offset += 8
		}
	} else /* isStr */ {
		strSize := maxOutputStrLen
		if mybtf.IsCharArray(res.Btf) {
			arr, _ := mybtf.UnderlyingType(res.Btf).(*btf.Array)
			strSize = int(arr.Nelems)
		} else {
			res.LabelUsed = true
			arg.emit(
				asm.JEq.Imm(res.Reg, 0, labelExit),
			)
		}

		if res.Reg != asm.R3 {
			arg.emit(
				asm.Mov.Reg(asm.R3, res.Reg),
			)
		}
		if res.Arena {
			arg.emit(cc.ArenaTranslate(arg.arena)...)
		}
		if offset != 0 {
			arg.emit(
				asm.Mov.Imm(asm.R2, int32(strSize)),
				asm.Mov.Reg(asm.R1, outputArgRegBuff),
				asm.Add.Imm(asm.R1, int32(offset)),
				asm.FnProbeReadKernelStr.Call(),
			)
		} else {
			arg.emit(
				asm.Mov.Imm(asm.R2, int32(strSize)),
				asm.Mov.Reg(asm.R1, outputArgRegBuff),
				asm.FnProbeReadKernelStr.Call(),
			)
		}
		offset += strSize
	}

	return offset, nil
}

func (arg *funcArgumentOutput) compile(params []btf.FuncParam, ret btf.Type, krnl, spec *btf.Spec, arena *cc.ArenaInfo, offset, flags int, labelExit string) (int, error) {
	arg.arena = arena

	mode := cc.MemoryReadModeProbeRead
	if _, err := spec.AnyTypeByName("bpf_rdonly_cast"); err == nil {
		mode = cc.MemoryReadModeCoreRead
	}
	if forceProbeReadKernel {
		mode = cc.MemoryReadModeProbeRead
	}

	res, err := cc.CompileEvalExpr(cc.CompileExprOptions{
		Expr:          arg.expr,
		Params:        params,
		RetvalType:    ret,
		Spec:          spec,
		Kernel:        krnl,
		LabelExit:     labelExit,
		ReservedStack: argOutputStackOff,
		UsedRegisters: []asm.Register{outputArgRegBuff, outputArgRegArgs},
		Maps:          arg.maps,
		Arena:         arena,

		MemoryReadMode: mode,
		MemoryReadFlag: cc.MemoryReadFlag(flags),
	})
	if err != nil {
		return 0, fmt.Errorf("failed to compile expr '%s': %w", arg.expr, err)
	}
	size, err := btf.Sizeof(res.Btf)
	if err != nil {
		return 0, fmt.Errorf("failed to get size of btf type %v: %w", res.Btf, err)
	}

	arg.t = res.Btf
	arg.mem = res.Mem
	arg.isNumPtr = btfx.IsNumberPointer(res.Btf)
	arg.isStr = mybtf.IsConstCharPtr(res.Btf) || mybtf.IsCharArray(res.Btf)

	orgOffset := offset

	arg.insn = res.Insns
	switch res.Type {
	case cc.EvalResultTypeDeref:
		arg.isDeref = true
		offset, err = arg.genDerefInsns(&res, offset, size, labelExit)

	case cc.EvalResultTypeBuf, cc.EvalResultTypeString, cc.EvalResultTypePkt,
		cc.EvalResultTypeAddr, cc.EvalResultTypePort, cc.EvalResultTypeSlice,
		cc.EvalResultTypeHex, cc.EvalResultTypeInt, cc.EvalResultTypeArena:
		arg.isBuf = res.Type == cc.EvalResultTypeBuf
		arg.isString = res.Type == cc.EvalResultTypeString
		arg.isPkt = res.Type == cc.EvalResultTypePkt
		arg.pktType = res.Pkt
		arg.isAddr = res.Type == cc.EvalResultTypeAddr
		arg.addrType = res.Addr
		arg.isPort = res.Type == cc.EvalResultTypePort
		arg.portType = res.Port
		arg.isSlice = res.Type == cc.EvalResultTypeSlice
		arg.isHex = res.Type == cc.EvalResultTypeHex
		arg.isArena = res.Type == cc.EvalResultTypeArena
		arg.isInt = res.Type == cc.EvalResultTypeInt
		arg.intType = res.Int
		offset, err = arg.genBufInsns(&res, offset, size, labelExit)

	default:
		arg.isHist = res.Type == cc.EvalResultTypeHist
		arg.isTDig = res.Type == cc.EvalResultTypeTDigest
		offset, err = arg.genDefaultInsns(&res, offset, size, labelExit)
	}
	if err != nil {
		return 0, fmt.Errorf("failed to generate insns: %w", err)
	}

	arg.trueDataSize = offset - orgOffset

	if res.LabelUsed {
		arg.emit(
			asm.Mov.Imm(asm.R0, 0),
			cc.Ja(1),
			asm.Mov.Imm(asm.R0, 1).WithSymbol(labelExit), // null-pointer dereferencing exception
			asm.StoreMem(outputArgRegBuff, int16(offset), asm.R0, asm.Byte),
		)
	} else {
		arg.emit(
			asm.Mov.Imm(asm.R0, 0),
			asm.StoreMem(outputArgRegBuff, int16(offset), asm.R0, asm.Byte),
		)
	}
	offset += 1

	arg.size = offset - orgOffset
	return offset, nil
}

func (arg *funcArgumentOutput) match(params []btf.FuncParam) bool {
	for _, name := range arg.vars {
		if name == cc.RetvalName {
			continue
		}

		if !slices.ContainsFunc(params, func(p btf.FuncParam) bool {
			return p.Name == name
		}) {
			return false
		}
	}

	return true
}

func (arg *argDataOutput) genExitLabel() string {
	label := fmt.Sprintf("%s_%d", outputArgLabelExit, arg.labelCnt)
	arg.labelCnt++
	return label
}

func (arg *argDataOutput) matchParams(params []btf.FuncParam, ret btf.Type, spec *btf.Spec, arena *cc.ArenaInfo, allowRetval bool) ([]funcArgumentOutput, int, error) {
	args := make([]funcArgumentOutput, 0, 12)

	krnl := getKernelBTF()
	offset := 0
	for _, a := range arg.args {
		if slices.Contains(a.vars, cc.RetvalName) {
			if !allowRetval {
				continue
			}
			matched, err := cc.MatchRetvalType(a.expr, ret, spec, krnl)
			if err != nil {
				return nil, 0, fmt.Errorf("failed to match %s type for expr '%s': %w", cc.RetvalName, a.expr, err)
			}
			if !matched {
				continue
			}
		}
		if !a.match(params) {
			continue
		}

		a := a
		var err error
		offset, err = a.compile(params, ret, krnl, spec, arena, offset, 0, arg.genExitLabel())
		if err != nil {
			return nil, 0, fmt.Errorf("failed to compile expr '%s': %w", a.expr, err)
		}

		args = append(args, a)
	}

	return args, offset, nil
}

func (arg *argDataOutput) genInsns(args []funcArgumentOutput) asm.Instructions {
	// output_arg(__u64 *args, void *buff)

	var insns asm.Instructions
	insns = append(
		insns,
		asm.Mov.Reg(asm.R9, asm.R1), // R9 = args
		asm.Mov.Reg(asm.R8, asm.R2), // R8 = buff
	)

	argsInsns := make([]asm.Instructions, 0, len(args)+1)
	argsInsns = append(argsInsns, insns)
	for _, a := range args {
		argsInsns = append(argsInsns, a.insn)
	}
	insns = slices.Concat(argsInsns...)

	insns = append(
		insns,
		asm.Return(),
	)

	return insns
}

func clearOutputArgSubprog(prog *ebpf.ProgramSpec) {
	clearOutputSubprog(prog, outputArgStub)
}

func (arg *argDataOutput) clear(prog *ebpf.ProgramSpec) {
	clearOutputSubprog(prog, outputArgStub)
}

func (arg *argDataOutput) inject(prog *ebpf.ProgramSpec, args []funcArgumentOutput) {
	if len(args) == 0 {
		arg.clear(prog)
		return
	}

	insns := arg.genInsns(args)
	injectInsns(prog, outputArgStub, insns)
}
