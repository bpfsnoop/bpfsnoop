// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package cc

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	c2go "rsc.io/c2go/cc"

	"github.com/bpfsnoop/bpfsnoop/internal/btfx"
	"github.com/bpfsnoop/bpfsnoop/internal/test"
)

func TestDecodeStrLiteral(t *testing.T) {
	maxLit := strings.Repeat("界", 85)
	for _, tt := range []struct {
		name    string
		texts   []string
		want    string
		wantErr string
	}{
		{"empty", []string{`""`}, "", ""},
		{"escaped and concatenated", []string{`"a\n"`, `"b"`}, "a\nb", ""},
		{"255 bytes", []string{strconv.Quote(maxLit)}, maxLit, ""},
		{"256 bytes across tokens", []string{strconv.Quote(maxLit), `"a"`}, "", "string literal exceeds 255 bytes"},
		{"embedded NUL", []string{`"a\x00b"`}, "", "string literal contains NUL"},
		{"invalid escape", []string{`"\q"`}, "", "invalid string literal"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeStrLiteral(&c2go.Expr{Op: c2go.String, Texts: tt.texts})
			if tt.wantErr != "" {
				test.AssertErrorPrefix(t, err, tt.wantErr)
				return
			}
			test.AssertNoErr(t, err)
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCompileStrComparison(t *testing.T) {
	opts := CompileExprOptions{
		Expr:   `str(p, 256) == "l" "\x6f"`,
		Params: []btf.FuncParam{{Name: "p", Type: &btf.Pointer{Target: &btf.Const{Type: btfx.NewCharArray(1).Type}}}},
		Spec:   testBtf, Kernel: testBtf, LabelExit: "exit",
		StrLiterals: map[string]uint32{"lo": 5},
	}
	insns, err := CompileFilterExpr(opts)
	test.AssertNoErr(t, err)
	test.AssertEqualSlice(t, insns, asm.Instructions{
		asm.Mov.Reg(asm.R9, asm.R1),
		asm.LoadMem(asm.R8, asm.R9, 0, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.R8),
		asm.Mov.Imm(asm.R2, StrLitSize),
		asm.Mov.Imm(asm.R3, 5),
		asm.Mov.Imm(asm.R4, 1),
		asm.Call.Label("bpfsnoop_str_cmp"),
		asm.Mov.Reg(asm.R8, asm.R0),
		asm.Mov.Reg(asm.R0, asm.R8),
		asm.Return(),
	})

	opts.Expr = `("lo") != (str(p))`
	opts.Params[0].Type = btfx.NewCharArray(2)
	opts.UsedRegisters = []asm.Register{asm.R9, asm.R3}
	res, err := CompileEvalExpr(opts)
	test.AssertNoErr(t, err)
	test.AssertEqualSlice(t, res.Insns, asm.Instructions{
		asm.LoadMem(asm.R8, asm.R9, 0, asm.DWord),
		asm.StoreMem(asm.RFP, -16, asm.R3, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.R8),
		asm.Mov.Imm(asm.R2, 2),
		asm.Mov.Imm(asm.R3, 5),
		asm.Mov.Imm(asm.R4, 0),
		asm.Call.Label("bpfsnoop_str_cmp"),
		asm.Mov.Reg(asm.R8, asm.R0),
		asm.LoadMem(asm.R3, asm.RFP, -16, asm.DWord),
	})
}

func TestStrComparisonArrayElementSize(t *testing.T) {
	opts := CompileExprOptions{
		Expr:   `str(a) == "x"`,
		Params: []btf.FuncParam{{Name: "a", Type: &btf.Array{Type: getU32Btf(t), Nelems: 2}}},
		Spec:   testBtf, Kernel: testBtf, LabelExit: "exit",
		StrLiterals: map[string]uint32{"x": 0},
	}
	_, err := CompileFilterExpr(opts)
	test.AssertErrorPrefix(t, err, "failed to evaluate expression: disallow non-1-byte-size type")

	// An explicit size interprets the source as a byte buffer.
	opts.Expr = `str(a, 8) == "x"`
	_, err = CompileFilterExpr(opts)
	test.AssertNoErr(t, err)
}

func TestStrComparisonErrors(t *testing.T) {
	for _, tt := range []struct{ expr, want string }{
		{`str(prog->aux->attach_func_name, 512) == "x"`, "size 512 in str() is larger than limit 256"},
		{`n == "x"`, "string literal comparison requires str()"},
		{`str(skb, 4294967297) == "x"`, "str() size exceeds uint32"},
		{`str(skb, 0) == "x"`, "str() size must be greater than 0"},
		{`str(skb->dev->name) == n`, "str() can only be compared with a string literal"},
		{`str(skb) == "a\x00"`, "string literal contains NUL"},
		{`str(skb) == "missing"`, "missing index"},
		{`str(skb->nope) == "x"`, "failed to evaluate str() argument: failed to find member nope"},
		{`str(skb) == "x"`, "str() of a pointer must have a size"},
		{`str(n) == "x"`, "disallow non-{pointer,array} type"},
	} {
		t.Run(tt.expr, func(t *testing.T) {
			c := prepareCompiler(t)
			c.strLiterals = map[string]uint32{"x": 0}
			_, err := c.evaluate(prepareCcExpr(t, tt.expr))
			test.AssertErrorPrefix(t, err, tt.want)
		})
	}
	c := prepareCompiler(t)
	c.strLiterals = map[string]uint32{"": 0}
	c.markRegisterAllUsed()
	_, err := c.evaluate(prepareCcExpr(t, `str(skb->dev->name) == ""`))
	if !errors.Is(err, ErrRegisterNotEnough) {
		t.Fatalf("expected register exhaustion, got %v", err)
	}
}

func TestStrComparisonSize(t *testing.T) {
	for _, tt := range []struct {
		expr string
		size int64
	}{
		{`str(skb, 8) == "lo"`, 8},
		{`str(skb->dev->name) == "lo"`, 16},
		{`str(skb->dev->name, 32) != "lo"`, 32},
		{`str(skb->dev->name, 4) == "lo"`, 4},
		{`str(prog->aux->attach_func_name, 8) == "lo"`, 8},
		{`str(prog->aux->attach_func_name, 256) == "lo"`, StrLitSize},
	} {
		t.Run(tt.expr, func(t *testing.T) {
			c := prepareCompiler(t)
			c.strLiterals = map[string]uint32{"lo": 0}
			_, err := c.evaluate(prepareCcExpr(t, tt.expr))
			test.AssertNoErr(t, err)
			test.AssertEqualSlice(t, c.insns[len(c.insns)-5:len(c.insns)-3], asm.Instructions{
				asm.Mov.Imm(asm.R2, int32(tt.size)),
				asm.Mov.Imm(asm.R3, 0),
			})
		})
	}
}
