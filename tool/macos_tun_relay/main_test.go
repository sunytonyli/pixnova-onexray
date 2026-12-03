//go:build darwin

package main

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"
)

// This entry point is driven by the isolated macOS runner. The production
// relay never accepts routes or Xray configuration from its caller.
func TestRelayControlFileDescriptor(t *testing.T) {
	if os.Getenv("ONEXRAY_TEST_CONTROL") == "" {
		t.Skip("requires the isolated macOS runner and non-root socket owner")
	}
	uid, err := strconv.ParseUint(os.Getenv("ONEXRAY_TEST_UID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(os.Getenv("ONEXRAY_TEST_SOCKS_PORT"), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	opts := relayOptions{
		socket: os.Getenv("ONEXRAY_TEST_CONTROL"),
		uid:    uint(uid),
		port:   uint(port),
	}
	config, err := relayConfig(opts.port, false, []string{"203.0.113.77/32"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := serveConfig(ctx, opts, config); err != nil {
		t.Fatal(err)
	}
}
