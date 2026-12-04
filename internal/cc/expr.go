// Copyright 2025 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package cc

import (
	"fmt"
	"slices"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"rsc.io/c2go/cc"
)

const (
	argsReg = asm.R9
)

type MemoryReadMode int

const (
	MemoryReadModeProbeRead MemoryReadMode = iota
	MemoryReadModeCoreRead
	MemoryReadModeDirectRead
)

type MemoryReadFlag int

const (
	MemoryReadFlagProbe MemoryReadFlag = 1 << iota
	MemoryReadFlagForce
)

type CompileExprOptions struct {
	Expr          string
	Params        []btf.FuncParam
	RetvalType    btf.Type
	Spec, Kernel  btfSpecer
	LabelExit     string
	ReservedStack int
	UsedRegisters []asm.Register
	Maps          map[BPFMapID]BPFMap

	MemoryReadMode MemoryReadMode
	MemoryReadFlag MemoryReadFlag

	// Arena of the traced prog, if any. Memory is read through its params
	// that point into the arena at its kernel mapping.
	Arena *ArenaInfo
}

func CompileFilterExpr(opts CompileExprOptions) (asm.Instructions, error) {
	var err error
	opts, err = prepareCompileOptions(opts, false)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare expression: %w", err)
	}
	c, err := newCompiler(opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create compiler: %w", err)
	}

	c.emit(asm.Mov.Reg(argsReg, asm.R1)) // cache args to r9
	c.regalloc.registers[asm.R9] = true

	if err := c.compile(opts.Expr); err != nil {
		return nil, err
	}

	c.emit(asm.Return())

	return c.insns, nil
}

func (c *compiler) compile(expr string) error {
	e, err := cc.ParseExpr(expr)
	if err != nil {
		return fmt.Errorf("failed to parse expression: %w", err)
	}

	supportedOps := []cc.ExprOp{
		cc.AndAnd,
		cc.EqEq,
		cc.Gt,
		cc.GtEq,
		cc.Lt,
		cc.LtEq,
		cc.Not,
		cc.NotEq,
		cc.OrOr,
	}
	if !slices.Contains(supportedOps, e.Op) {
		return fmt.Errorf("top op '%s' of expression must be one of %v", e.Op, supportedOps)
	}

	val, err := c.evaluate(e)
	if err != nil {
		return fmt.Errorf("failed to evaluate expression: %w", err)
	}
	if val.isConstant() {
		return fmt.Errorf("disallow constant value (%d) expression: '%s'", val.num, expr)
	}

	// The val.kind must be Materialized here, because the val.kind of the
	// above ops must be one of [Constant, Materialized].

	if c.labelExitUsed {
		// A failed read can jump here before the result register is initialized.
		// Give that path its own write-only initialization instead of entering
		// the final expression instruction (which may read the register).
		c.emit(Ja(1), asm.Mov.Imm(val.reg, 0).WithSymbol(c.labelExit))
	}

	if val.reg != asm.R0 {
		c.emit(asm.Mov.Reg(asm.R0, val.reg))
	}

	return nil
}

type EvalResultType int

const (
	EvalResultTypeDefault EvalResultType = iota
	EvalResultTypeDeref
	EvalResultTypeBuf
	EvalResultTypeString
	EvalResultTypePkt
	EvalResultTypeAddr
	EvalResultTypePort
	EvalResultTypeSlice
	EvalResultTypeHex
	EvalResultTypeInt
	EvalResultTypeHist
	EvalResultTypeTDigest
	EvalResultTypeArena
)

type EvalResult struct {
	Insns asm.Instructions
	Reg   asm.Register
	Btf   btf.Type
	Mem   *btf.Member
	Type  EvalResultType
	Size  int
	Off   int
	Pkt   string // pkt type, e.g. "eth", "ip4", "ip6", "icmp", "icmp6", "tcp" and "udp"
	Addr  string // addr type, e.g. "eth", "eth2", "ip4", "ip42", "ip6", "ip62"
	Port  string // port type, e.g. "port", "port2"
	Int   string // number type, e.g. "u8", "u16", "u32", "u64", "s8", "s16", "s32", "s64", "le16", "le32", "le64", "be16", "be32" and "be64"

	LabelUsed bool

	// Arena is set if Reg may hold an address in the arena, which has to be
	// translated before reading memory at it, see ArenaTranslate().
	Arena bool
}

func CompileEvalExpr(opts CompileExprOptions) (EvalResult, error) {
	var res EvalResult
	var err error
	opts, err = prepareCompileOptions(opts, true)
	if err != nil {
		return res, fmt.Errorf("failed to prepare expression: %w", err)
	}

	c, err := newCompiler(opts)
	if err != nil {
		return res, fmt.Errorf("failed to create compiler: %w", err)
	}

	e, err := cc.ParseExpr(opts.Expr)
	if err != nil {
		return res, fmt.Errorf("failed to parse expression: %w", err)
	}

	// r9 must be used as args

	for _, reg := range opts.UsedRegisters {
		c.regalloc.MarkUsed(reg)
	}

	dataOffset := int64(0)
	dataSize := int64(0)

	var fnName string
	evaluatingExpr := e
	switch e.Op {
	case cc.Indir:
		res.Type = EvalResultTypeDeref
		evaluatingExpr = e.Left

	case cc.Call:
		if e.Left.Op != cc.Name {
			return res, fmt.Errorf("function call must have a constant name")
		}
		if isBuiltinFunc(e.Left.Text) {
			switch e.Left.Text {
			case arenaFn:
				res.Type = EvalResultTypeArena // dumped as a whole
			case strFn:
				res.Type = EvalResultTypeString // output as a string
				fnName = strFn
			}
			break // Scalar builtins are evaluated with the full expression.
		}

		val, err := compileFuncCall(e)
		if err != nil {
			return res, fmt.Errorf("failed to compile function call: %w", err)
		}

		res.Type = val.typ
		res.Pkt = val.pkt
		res.Addr = val.addr
		res.Port = val.port
		dataSize = val.dataSize
		dataOffset = val.dataOffset
		evaluatingExpr = val.expr
		fnName = e.Left.Text
	}

	val, err := c.evaluate(evaluatingExpr)
	if err != nil {
		return res, fmt.Errorf("failed to evaluate expression: %w", err)
	}
	if val.isConstant() && (opts.MemoryReadFlag&MemoryReadFlagForce) == 0 {
		return res, fmt.Errorf("disallow constant value (%d) expression: '%s'", val.num, opts.Expr)
	}

	res.Arena = c.isArenaBase(val)

	// Materialize if needed
	if !val.isConstant() {
		val, err = c.materialize(val)
		if err != nil {
			return res, fmt.Errorf("failed to materialize expression: %w", err)
		}
	}

	if err := postCheckFuncCall(&res, val, dataOffset, dataSize, fnName); err != nil {
		return res, err
	}

	res.Insns = c.insns
	res.Reg = val.reg
	res.LabelUsed = c.labelExitUsed

	return res, nil
}

func (c *compiler) pushUsedCallerSavedRegsN(n int) {
	usedRegNr := 0
	for i := range n {
		reg := asm.R1 + asm.Register(i)
		if c.regalloc.IsUsed(reg) {
			usedRegNr++
		}
	}

	offset := c.reservedStack + usedRegNr*8
	if c.regalloc.IsUsed(asm.R0) {
		c.emit(asm.StoreMem(asm.RFP, int16(-offset-8), asm.R0, asm.DWord))
	}

	for i := range usedRegNr {
		reg := asm.R1 + asm.Register(i)
		c.emit(asm.StoreMem(asm.RFP, int16(-offset+i*8), reg, asm.DWord))
	}
}

func (c *compiler) pushUsedCallerSavedRegs() {
	c.pushUsedCallerSavedRegsN(5)
}

func (c *compiler) popUsedCallerSavedRegsN(n int) {
	usedRegNr := 0
	for i := range n {
		reg := asm.R1 + asm.Register(i)
		if c.regalloc.IsUsed(reg) {
			usedRegNr++
		}
	}

	offset := c.reservedStack + usedRegNr*8

	for i := range usedRegNr {
		reg := asm.R1 + asm.Register(i)
		c.emit(asm.LoadMem(reg, asm.RFP, int16(-offset+i*8), asm.DWord))
	}

	if c.regalloc.IsUsed(asm.R0) {
		c.emit(asm.LoadMem(asm.R0, asm.RFP, int16(-offset-8), asm.DWord))
	}
}

func (c *compiler) popUsedCallerSavedRegs() {
	c.popUsedCallerSavedRegsN(5)
}
