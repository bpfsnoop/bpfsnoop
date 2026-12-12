// Copyright 2025 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package cc

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/bpfsnoop/bpfsnoop/internal/slicex"
	c2go "rsc.io/c2go/cc"
)

var builtinVars = map[string]int64{
	"NULL":  0,
	"null":  0,
	"false": 0,
	"true":  1,
}

func isBuiltinVar(name string) bool {
	_, ok := builtinVars[name]
	return ok
}

// ExprAnalysis contains the parser-facing form and variable metadata for an
// expression. RetvalCast is empty when the expression doesn't use $retval.
type ExprAnalysis struct {
	CompilerExpr string
	Vars         []string
	Maps         []BPFMapID
	StrLiterals  []string // Decoded string literals in expression order, excluding map names.
	RetvalCast   string
	retvalExpr   *c2go.Expr
}

// AnalyzeOutputExpr analyzes an expression and permits top-level output helpers.
func AnalyzeOutputExpr(expr string) (ExprAnalysis, error) {
	return analyzeExpr(expr, true)
}

// AnalyzeFilterExpr analyzes a filter without permitting output helpers.
func AnalyzeFilterExpr(expr string) (ExprAnalysis, error) {
	return analyzeExpr(expr, false)
}

type exprAnalyzer struct {
	result            ExprAnalysis
	root              *c2go.Expr
	allowOutputHelper bool
	varsRoot          *c2go.Expr
	excluded          map[*c2go.Expr]bool // Callees and map identifiers.
	parents           []*c2go.Expr
	uncastRetval      bool
	err               error
}

func analyzeExpr(expr string, allowOutputHelper bool) (ExprAnalysis, error) {
	a := exprAnalyzer{allowOutputHelper: allowOutputHelper}
	a.result.CompilerExpr = rewriteRetval(expr)

	root, err := c2go.ParseExpr(a.result.CompilerExpr)
	if err != nil {
		return a.result, fmt.Errorf("failed to parse expression: %w", err)
	}

	if err := a.inspect(root); err != nil {
		return a.result, err
	}

	if a.result.CompilerExpr != expr && (a.result.retvalExpr == nil || a.uncastRetval) {
		return a.result, fmt.Errorf("%s requires an explicit concrete cast", RetvalName)
	}

	a.collectVars()
	return a.result, nil
}

func (a *exprAnalyzer) inspect(root *c2go.Expr) error {
	a.root, a.varsRoot = root, root
	a.excluded = make(map[*c2go.Expr]bool)
	c2go.Walk(root, a.enter, a.leave)
	if a.err != nil {
		return a.err
	}

	maps := a.result.Maps
	slices.SortFunc(maps, func(a, b BPFMapID) int { return strings.Compare(a.String(), b.String()) })
	a.result.Maps = slices.Compact(maps)
	return nil
}

func (a *exprAnalyzer) enter(node c2go.Syntax) {
	e, ok := node.(*c2go.Expr)
	if !ok {
		return
	}

	var err error
	switch e.Op {
	case c2go.Call:
		err = a.inspectCall(e)
	case c2go.String:
		if !a.excluded[e] {
			err = a.collectLiteral(e)
		}
	case c2go.Name:
		if e.Text == retvalCompilerName {
			err = a.inspectRetval(e)
		}
	}
	if err != nil {
		a.err = errors.Join(a.err, err)
	}
	a.parents = append(a.parents, e)
}

func (a *exprAnalyzer) leave(node c2go.Syntax) {
	if _, ok := node.(*c2go.Expr); ok {
		a.parents = a.parents[:len(a.parents)-1]
	}
}

func (a *exprAnalyzer) inspectCall(e *c2go.Expr) error {
	if e.Left.Op != c2go.Name {
		return errors.New("function call must have a constant name")
	}

	name := e.Left.Text
	if !isBuiltinFunc(name) {
		if !a.allowOutputHelper || e != a.root {
			return fmt.Errorf("invalid function call %s()", name)
		}

		call, err := compileFuncCall(e)
		if err != nil {
			return err
		}

		// Only the first argument of an output helper supplies variables.
		a.varsRoot = call.expr
		return nil
	}

	a.excluded[e.Left] = true
	if isMapFunc(name) {
		id, err := expr2mapID(e)
		if err != nil {
			return err
		}

		a.result.Maps = append(a.result.Maps, id)
		a.excluded[e.List[0]] = true
	}
	return nil
}

func (a *exprAnalyzer) collectLiteral(e *c2go.Expr) error {
	lit, err := decodeStrLiteral(e)
	if err != nil {
		return err
	}

	a.result.StrLiterals = append(a.result.StrLiterals, lit)
	return nil
}

func (a *exprAnalyzer) inspectRetval(e *c2go.Expr) error {
	for _, parent := range slices.Backward(a.parents) {
		if parent.Op == c2go.Paren {
			continue
		}

		if parent.Op != c2go.Cast || !enclosesThroughParens(parent.Left, e) {
			break
		}

		cast := parent.Type.String()
		if !validRetvalCast(parent.Type) {
			return fmt.Errorf("%s has invalid non-scalar cast %q", RetvalName, cast)
		}

		if a.result.retvalExpr == nil {
			a.result.retvalExpr = parent
			a.result.RetvalCast = cast
		} else if a.result.RetvalCast != cast {
			return fmt.Errorf("%s has conflicting casts %q and %q", RetvalName, a.result.RetvalCast, cast)
		}
		return nil
	}
	a.uncastRetval = true
	return nil
}

func (a *exprAnalyzer) collectVars() {
	var names []string
	c2go.Walk(a.varsRoot, func(node c2go.Syntax) {
		e, ok := node.(*c2go.Expr)
		if !ok || e.Op != c2go.Name || a.excluded[e] {
			return
		}

		name := e.Text
		if name == retvalCompilerName {
			name = RetvalName
		}

		if !isBuiltinVar(name) {
			names = append(names, name)
		}
	}, func(c2go.Syntax) {})
	a.result.Vars = slicex.SortCompact(names)
}

func ExtractVarNames(expr string) ([]string, error) {
	analysis, err := AnalyzeOutputExpr(expr)
	return analysis.Vars, err
}
