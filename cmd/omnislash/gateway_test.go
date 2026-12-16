package main

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
)

func TestRunDispatchesDaemonAndGateway(t *testing.T) {
	if err := run([]string{"daemon", "-version"}); err != nil {
		t.Fatalf("daemon dispatch: %v", err)
	}
	if err := run([]string{"gateway", "-does-not-exist"}); err == nil {
		t.Fatal("gateway accepted unknown flag")
	}
	if err := run([]string{"does-not-exist"}); err == nil {
		t.Fatal("run accepted unknown command")
	}
}

func TestGatewayRejectsMissingProxyFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-proxies.txt")
	err := cmdGateway([]string{"-proxies", missing})
	if err == nil {
		t.Fatal("gateway accepted a missing proxies file")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("gateway error = %v, want missing proxies file", err)
	}
}
