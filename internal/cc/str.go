// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0
package cc

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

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
