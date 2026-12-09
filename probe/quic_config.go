package probe

import (
	"time"

	quic "github.com/bogdanfinn/quic-go-utls"
)

const (
	// QUICInitialPacketSize is deliberately the RFC 9000 minimum. A SOCKS5 UDP
	// relay does not propagate ICMP Packet Too Big, so DPLPMTUD probes above
	// 1200 bytes are black-holed. Keeping the first flight at 1200 also leaves
	// room for the 10–22 byte SOCKS5 UDP header inside a normal 1500-byte MTU.
	QUICInitialPacketSize uint16 = 1200
)

// NewQUICConfig returns the transport policy for probe traffic that runs over a
// pinned SOCKS5 UDP association. Path MTU discovery is disabled for the reason
// documented on QUICInitialPacketSize: there is no reliable ICMP feedback
// through the relay, and a lost probe would look like a target timeout.
func NewQUICConfig() *quic.Config {
	return &quic.Config{
		InitialPacketSize:       QUICInitialPacketSize,
		DisablePathMTUDiscovery: true,
		HandshakeIdleTimeout:    10 * time.Second,
		MaxIdleTimeout:          30 * time.Second,
	}
}
