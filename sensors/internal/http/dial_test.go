// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import "net"

type nethttpDialer struct{}

func (nethttpDialer) dial(addr string) (net.Conn, error) { return net.Dial("tcp", addr) }
