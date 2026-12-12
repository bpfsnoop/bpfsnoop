// Copyright 2026 Leon Hwang.
// SPDX-License-Identifier: Apache-2.0

package cc

import (
	"strconv"
	"strings"
	"testing"

	c2go "rsc.io/c2go/cc"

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
