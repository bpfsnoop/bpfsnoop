#!/usr/bin/env bash
# Copyright 2026 Leon Hwang.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

profile=$(mktemp)
trap 'rm -f "$profile"' EXIT

go test -count=1 -race -timeout 60s -coverpkg=./internal/cc \
    -coverprofile="$profile" -covermode atomic ./internal/cc
go tool cover -func="$profile"

awk '
    NR > 1 && $2 > 0 {
        statements += $2
        if ($3 == 0) {
            print "Uncovered statements at " $1
            uncovered = 1
        }
    }
    END { exit (!statements || uncovered) }
' "$profile"
