// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package cc

import (
	"encoding/binary"
	"fmt"
	"math"

	"github.com/Asphaltt/mybtf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"rsc.io/c2go/cc"

	"github.com/bpfsnoop/bpfsnoop/internal/btfx"
)

const (
	byteOrderH2ns = "h2ns"
	byteOrderN2hs = "n2hs"
	byteOrderH2nl = "h2nl"
	byteOrderN2hl = "n2hl"

	mapLookupFn            = "map_lookup"
	bpfMapLookupElemHelper = "bpf_map_lookup_elem"

	arenaFn = "arena"

	strFn = "str"
)

func isBuiltinFunc(name string) bool {
	switch name {
	case byteOrderH2ns, byteOrderN2hs, byteOrderH2nl, byteOrderN2hl,
		mapLookupFn, bpfMapLookupElemHelper, arenaFn, strFn:
		return true
	default:
		return false
	}
}

// isMapFunc reports whether a func takes a map as its first argument.
func isMapFunc(name string) bool {
	switch name {
	case mapLookupFn, bpfMapLookupElemHelper, arenaFn:
		return true
	default:
		return false
	}
}

func byteOrderFunc2size(name string) asm.Size {
	switch name {
	case byteOrderH2ns, byteOrderN2hs:
		return asm.Half
	default:
		return asm.Word
	}
}

func (c *compiler) evaluateCall(expr *cc.Expr) (exprValue, error) {
	if expr.Left.Op != cc.Name {
		return exprValue{}, fmt.Errorf("function call must have a constant name")
	}

	name := expr.Left.Text
	switch name {
	case byteOrderH2ns, byteOrderN2hs, byteOrderH2nl, byteOrderN2hl:
		return c.evaluateByteOrderCall(expr)

	case mapLookupFn, bpfMapLookupElemHelper:
		return c.evaluateMapCall(expr)

	case arenaFn:
		return c.evaluateArenaCall(expr)

	case strFn:
		return c.evaluateStrCall(expr)

	default:
		return exprValue{}, fmt.Errorf("invalid function call %s()", name)
	}
}

func (c *compiler) evaluateByteOrderCall(expr *cc.Expr) (exprValue, error) {
	name := expr.Left.Text
	if len(expr.List) != 1 {
		return exprValue{}, fmt.Errorf("%s() must have 1 argument", name)
	}

	val, err := c.evaluate(expr.List[0])
	if err != nil {
		return exprValue{}, fmt.Errorf("failed to evaluate %s() argument: %w", name, err)
	}
	if !val.isConstant() || val.btf != nil {
		if _, ok := mybtf.UnderlyingType(val.btf).(*btf.Int); !ok {
			return exprValue{}, fmt.Errorf("%s() argument must be an int, got %v", name, val.btf)
		}
	}

	size := byteOrderFunc2size(name)
	typ := &btf.Int{Name: "unsigned short", Size: uint32(size.Sizeof()), Encoding: btf.Unsigned}

	// Convert to the unsigned parameter width before changing byte order.
	// Narrowing discards high bits; signed inputs are extended by materialize.
	if val.isConstant() {
		if val.btf != nil {
			val.num = c.adjustNumForType(val.num, val.btf, val.mem)
		}

		var buf [4]byte
		if size == asm.Half {
			binary.NativeEndian.PutUint16(buf[:2], uint16(val.num))
			val.num = int64(binary.BigEndian.Uint16(buf[:2]))
		} else {
			binary.NativeEndian.PutUint32(buf[:], uint32(val.num))
			val.num = int64(binary.BigEndian.Uint32(buf[:]))
		}
		val.btf = typ
		return val, nil
	}

	val, err = c.materialize(val)
	if err != nil {
		return exprValue{}, fmt.Errorf("failed to materialize %s() argument: %w", name, err)
	}

	// BPF_END also truncates and zero-extends to the selected width. Host to
	// network and network to host are the same operation for these integers.
	c.emit(asm.HostTo(asm.BE, val.reg, size))

	return newMaterialized(val.reg, typ), nil
}

// evaluateStrCall evaluates str(x, [size]) to the char array at x: x itself
// if it's an array and no size is given, else size bytes at x.
func (c *compiler) evaluateStrCall(expr *cc.Expr) (exprValue, error) {
	var size int64
	switch len(expr.List) {
	case 1:
	case 2:
		var err error
		size, err = parseExprNumber(expr.List[1])
		if err != nil {
			return exprValue{}, fmt.Errorf("%s() second argument must be a number: %w", strFn, err)
		}
		if size > math.MaxUint32 {
			return exprValue{}, fmt.Errorf("str() size exceeds uint32")
		}
		if size <= 0 {
			return exprValue{}, fmt.Errorf("%s() size must be greater than 0", strFn)
		}
	default:
		return exprValue{}, fmt.Errorf("%s() must have 1 or 2 arguments", strFn)
	}

	val, err := c.evaluate(expr.List[0])
	if err != nil {
		return exprValue{}, fmt.Errorf("failed to evaluate %s() argument: %w", strFn, err)
	}

	var typ btf.Type
	switch t := mybtf.UnderlyingType(val.btf).(type) {
	case *btf.Pointer:
		if size == 0 {
			return exprValue{}, fmt.Errorf("%s() of a pointer must have a size", strFn)
		}
		typ = btfx.NewCharArray(uint32(size))
	case *btf.Array:
		typ = val.btf
		// Materialize the array address without narrowing it to the array width.
		val.btf = &btf.Pointer{Target: t.Type}
		if size != 0 {
			typ = btfx.NewCharArray(uint32(size))
		}
	default:
		return exprValue{}, fmt.Errorf("disallow non-{pointer,array} type %v for %s()", t, strFn)
	}

	val, err = c.materialize(val)
	if err != nil {
		return exprValue{}, fmt.Errorf("failed to materialize %s() argument: %w", strFn, err)
	}

	val.btf = typ
	return val, nil
}
