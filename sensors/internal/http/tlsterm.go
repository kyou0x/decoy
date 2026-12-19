// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package http

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/decoy/sensors/internal/lure"
)

// Optional TLS termination in the sensor: the ClientHello is only visible to whoever
// terminates TLS, so this is how events get `ja4` and `tls_sni`. Behind a TLS-terminating
// proxy the sensor sees plain HTTP and both stay empty.

// helloConn is the raw TCP connection under a tls.Conn; it keeps the ClientHello summary.
type helloConn struct {
	net.Conn
	mu    sync.Mutex
	hello *lure.TLSHello
}

func (c *helloConn) set(h lure.TLSHello) {
	c.mu.Lock()
	c.hello = &h
	c.mu.Unlock()
}

func (c *helloConn) get() *lure.TLSHello {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hello
}

type helloListener struct{ net.Listener }

func (l helloListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &helloConn{Conn: c}, nil
}

// TLSConfig serves cert and records every ClientHello for JA4/SNI. Only HTTP/1.1 is
// offered so header wire order (JA4H) stays observable.
func TLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			if hc, ok := chi.Conn.(*helloConn); ok {
				hc.set(lure.HelloFrom(chi))
			}
			return nil, nil
		},
	}
}

// WrapTLS terminates TLS on l with cfg and records both the ClientHello (JA4, SNI) and
// the request header order (JA4H). Pair with Server.ConnContext = ConnContext.
func WrapTLS(l net.Listener, cfg *tls.Config) net.Listener {
	return WrapListener(tls.NewListener(helloListener{l}, cfg))
}

// LoadOrGenerateCert loads a PEM pair, or creates a self-signed ECDSA P-256 certificate
// for hosts (valid one year) when both paths are empty. generated reports the latter.
func LoadOrGenerateCert(certFile, keyFile string, hosts []string) (cert tls.Certificate, generated bool, err error) {
	if certFile != "" || keyFile != "" {
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
		return cert, false, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return cert, true, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return cert, true, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: firstOr(hosts, "localhost")},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return cert, true, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, true, nil
}

// SplitHosts parses a comma-separated host list, dropping blanks.
func SplitHosts(s string) []string {
	var out []string
	for _, h := range strings.Split(s, ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}

func firstOr(xs []string, def string) string {
	if len(xs) > 0 {
		return xs[0]
	}
	return def
}
