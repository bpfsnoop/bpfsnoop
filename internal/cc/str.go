// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package cc

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Asphaltt/mybtf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	c2go "rsc.io/c2go/cc"
)

const StrLitSize = 256 // Includes the terminating NUL.

func decodeStrLiteral(e *c2go.Expr) (string, error) {
	var lit strings.Builder
	for _, text := range e.Texts {
		s, err := strconv.Unquote(text)
		if err != nil {
			return "", fmt.Errorf("invalid string literal %s: %w", text, err)
		}

		if strings.IndexByte(s, 0) >= 0 {
			return "", errors.New("string literal contains NUL")
		}

		if lit.Len()+len(s) >= StrLitSize {
			return "", fmt.Errorf("string literal exceeds %d bytes", StrLitSize-1)
		}

		lit.WriteString(s)
	}
	return lit.String(), nil
}

func strArray(typ btf.Type) (*btf.Array, error) {
	t := mybtf.UnderlyingType(typ)
	arr, ok := t.(*btf.Array)
	if !ok {
		return nil, fmt.Errorf("disallow non-array type %v for str()", t)
	}
	if size, _ := btf.Sizeof(arr.Type); size != 1 {
		return nil, fmt.Errorf("disallow non-1-byte-size type %v for str()", arr.Type)
	}
	return arr, nil
}

func isStrCall(e *c2go.Expr) bool {
	return e.Op == c2go.Call && e.Left.Op == c2go.Name && e.Left.Text == strFn
}

func (c *compiler) evaluateStrComparison(call, literal *c2go.Expr, isEq bool) (exprValue, error) {
	if !isStrCall(call) {
		return exprValue{}, fmt.Errorf("string literal comparison requires str()")
	}

	lit, err := decodeStrLiteral(literal)
	if err != nil {
		return exprValue{}, err
	}

	idx, ok := c.strLiterals[lit]
	if !ok {
		return exprValue{}, fmt.Errorf("missing index for string literal %q", lit)
	}

	src, err := c.evaluateStrCall(call)
	if err != nil {
		return exprValue{}, err
	}
	arr, err := strArray(src.btf)
	if err != nil {
		return exprValue{}, err
	}
	size := arr.Nelems
	if size > StrLitSize {
		return exprValue{}, fmt.Errorf("size %d in str() is larger than limit %d", size, StrLitSize)
	}

	c.emitStrCmp(src.reg, size, idx, isEq)
	return newMaterialized(src.reg, &btf.Int{Name: "bool", Size: 1, Encoding: btf.Bool}), nil
}

// bpfsnoop_str_cmp(src, size, idx, is_eq) returns the comparison result
// or false on a read error, including for inequality.
func (c *compiler) emitStrCmp(reg asm.Register, size, idx uint32, isEq bool) {
	c.pushUsedCallerSavedRegs(reg)
	c.emit(asm.Mov.Reg(asm.R1, reg),
		asm.Mov.Imm(asm.R2, int32(size)),
		asm.Mov.Imm(asm.R3, int32(idx)),
		asm.Mov.Imm(asm.R4, int32(bool2int(isEq))),
		asm.Call.Label("bpfsnoop_str_cmp"),
		asm.Mov.Reg(reg, asm.R0))
	c.popUsedCallerSavedRegs(reg)
}
