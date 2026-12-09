package probe

import "testing"

func TestQUICConfigPinsMinimumInitialAndDisablesPMTUD(t *testing.T) {
	cfg := NewQUICConfig()
	if cfg.InitialPacketSize != QUICInitialPacketSize {
		t.Fatalf("InitialPacketSize = %d, want %d", cfg.InitialPacketSize, QUICInitialPacketSize)
	}
	if cfg.InitialPacketSize != 1200 {
		t.Fatalf("InitialPacketSize = %d, want the RFC 9000 minimum 1200", cfg.InitialPacketSize)
	}
	if !cfg.DisablePathMTUDiscovery {
		t.Fatal("DPLPMTUD must be disabled through a SOCKS5 UDP relay")
	}
	if cfg.HandshakeIdleTimeout <= 0 || cfg.MaxIdleTimeout <= 0 {
		t.Fatalf("timeouts must be bounded: %+v", cfg)
	}
}
