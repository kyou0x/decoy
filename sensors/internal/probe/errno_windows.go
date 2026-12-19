// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package probe

import "syscall"

// refusedErrnos: Winsock reports a refusal as WSAECONNREFUSED (local test runs only; the
// probe itself runs on Linux).
var refusedErrnos = []error{syscall.ECONNREFUSED, syscall.Errno(10061)}
