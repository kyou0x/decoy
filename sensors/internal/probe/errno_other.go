//go:build !windows

package probe

import "syscall"

var refusedErrnos = []error{syscall.ECONNREFUSED}
