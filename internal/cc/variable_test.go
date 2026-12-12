// Copyright 2025 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package cc

import (
	"testing"

	"github.com/cilium/ebpf/btf"

	"github.com/bpfsnoop/bpfsnoop/internal/test"
)

func TestExtractVarNames(t *testing.T) {
	t.Run("parse expr", func(t *testing.T) {
		_, err := ExtractVarNames("a ^^ b")
		test.AssertHaveErr(t, err)
		test.AssertStrPrefix(t, err.Error(), "failed to parse expression")
	})

	t.Run("no var", func(t *testing.T) {
		names, err := ExtractVarNames("1 > 2")
		test.AssertNoErr(t, err)
		test.AssertEmptySlice(t, names)
	})

	t.Run("one var", func(t *testing.T) {
		names, err := ExtractVarNames("a > 2")
		test.AssertNoErr(t, err)
		test.AssertEqualSlice(t, names, []string{"a"})
	})

	t.Run("two vars", func(t *testing.T) {
		names, err := ExtractVarNames("a > b")
		test.AssertNoErr(t, err)
		test.AssertEqualSlice(t, names, []string{"a", "b"})
	})

	t.Run("vars in func call", func(t *testing.T) {
		names, err := ExtractVarNames("str(skb->dev->name)")
		test.AssertNoErr(t, err)
		test.AssertEqualSlice(t, names, []string{"skb"})
	})
}

func TestAnalyzeExprRejectsInvalidCalls(t *testing.T) {
	t.Run("nonconstant callee", func(t *testing.T) {
		_, err := AnalyzeOutputExpr("(h2ns)(n)")
		test.AssertErrorPrefix(t, err, "function call must have a constant name")
	})

	for _, tt := range []struct {
		name   string
		expr   string
		callee string
	}{
		{"output helper", "hex(skb->head, 4) == 0", "hex"},
		{"unknown helper", "typo(skb->len) == 0", "typo"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			want := "invalid function call " + tt.callee + "()"
			_, err := AnalyzeOutputExpr(tt.expr)
			test.AssertErrorPrefix(t, err, want)

			_, err = CompileFilterExpr(CompileExprOptions{
				Expr:      tt.expr,
				Params:    []btf.FuncParam{{Name: "skb", Type: getSkbBtf(t)}},
				Spec:      testBtf,
				Kernel:    testBtf,
				LabelExit: "__label_exit",
			})
			test.AssertErrorPrefix(t, err, "failed to evaluate expression: "+want)
		})
	}
}

func TestAnalyzeOutputHelper(t *testing.T) {
	const expr = "hex(skb->head, 4)"
	analysis, err := AnalyzeOutputExpr(expr)
	test.AssertNoErr(t, err)
	test.AssertEqualSlice(t, analysis.Vars, []string{"skb"})

	_, err = AnalyzeFilterExpr(expr)
	test.AssertErrorPrefix(t, err, "invalid function call hex()")

	_, err = AnalyzeOutputExpr("hex()")
	test.AssertErrorPrefix(t, err, "invalid function call hex()")
}

func TestAnalyzeStrLiteralsOutsideComparisons(t *testing.T) {
	a, err := AnalyzeOutputExpr(`"hello"`)
	test.AssertNoErr(t, err)
	test.AssertEqualSlice(t, a.StrLiterals, []string{"hello"})

	a, err = AnalyzeFilterExpr(`flag ? "first" : "second"`)
	test.AssertNoErr(t, err)
	test.AssertEqualSlice(t, a.StrLiterals, []string{"first", "second"})
	test.AssertEqualSlice(t, a.Vars, []string{"flag"})
}

func TestAnalyzeStrLiterals(t *testing.T) {
	a, err := AnalyzeFilterExpr(`str(dev->name) == "lo" && ("a\n" "b") != (str(p)) && str(p) == "lo"`)
	test.AssertNoErr(t, err)
	test.AssertEqualSlice(t, a.StrLiterals, []string{"lo", "a\nb", "lo"})
	test.AssertEqualSlice(t, a.Vars, []string{"dev", "p"})

	a, err = AnalyzeOutputExpr(`str(map_lookup("counts", key)->name) == ""`)
	test.AssertNoErr(t, err)
	test.AssertEqualSlice(t, a.StrLiterals, []string{""})
	test.AssertEqualSlice(t, a.Maps, []BPFMapID{{Name: "counts"}})

	const expr = `str(p) == "$retval"`
	a, err = AnalyzeFilterExpr(expr)
	test.AssertNoErr(t, err)
	test.AssertEqualSlice(t, a.StrLiterals, []string{RetvalName})
	_, err = AnalyzeFilterExpr(`str(p) == "a\x00b"`)
	test.AssertErrorPrefix(t, err, "string literal contains NUL")
}

func TestAnalyzeExprMixedOperands(t *testing.T) {
	a, err := AnalyzeFilterExpr(`str(map_lookup("counts", str)->name) == "counts" && (int)($retval) > str`)
	test.AssertNoErr(t, err)
	test.AssertEqualSlice(t, a.Vars, []string{RetvalName, "str"})
	test.AssertEqualSlice(t, a.Maps, []BPFMapID{{Name: "counts"}})
	test.AssertEqualSlice(t, a.StrLiterals, []string{"counts"})
	if a.RetvalCast != "int" {
		t.Fatalf("got retval cast %q, want int", a.RetvalCast)
	}
}

func TestAnalyzeExprMultipleErrors(t *testing.T) {
	_, err := AnalyzeFilterExpr(`unknown(p) == "a\x00b"`)
	test.AssertErrorPrefix(t, err, "invalid function call unknown()\nstring literal contains NUL")
}
