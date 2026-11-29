package crypto

import (
	"bufio"
	"crypto/tls"
	"net"
	"time"
)

type peekedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *peekedConn) Read(b []byte) (int, error) {
	return c.br.Read(b)
}

// DualTLSListener accepts both TLS (0x16 ClientHello) and plain HTTP connections on the same TCP port,
// enabling zero-downtime one-click HTTPS switching on the Web management port (:8090) and smooth probe upgrades.
type DualTLSListener struct {
	net.Listener
	tlsConfig *tls.Config
}

func NewDualTLSListener(inner net.Listener, tlsCfg *tls.Config) net.Listener {
	if tlsCfg == nil {
		return inner
	}
	cfgCopy := tlsCfg.Clone()
	if cfgCopy.MinVersion == 0 {
		cfgCopy.MinVersion = tls.VersionTLS12
	}
	return &DualTLSListener{
		Listener:  inner,
		tlsConfig: cfgCopy,
	}
}

func (l *DualTLSListener) Accept() (net.Conn, error) {
	rawConn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(rawConn, 2048)
	_ = rawConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	hdr, peekErr := br.Peek(1)
	_ = rawConn.SetReadDeadline(time.Time{})

	wrapped := &peekedConn{Conn: rawConn, br: br}
	if peekErr == nil && len(hdr) == 1 && hdr[0] == 0x16 {
		return tls.Server(wrapped, l.tlsConfig), nil
	}
	return wrapped, nil
}
