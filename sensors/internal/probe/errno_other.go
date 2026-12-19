// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

//go:build !windows

package probe

import "syscall"

var refusedErrnos = []error{syscall.ECONNREFUSED}
