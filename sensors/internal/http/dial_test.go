package http

import "net"

type nethttpDialer struct{}

func (nethttpDialer) dial(addr string) (net.Conn, error) { return net.Dial("tcp", addr) }
