//go:build darwin

// The relay owns the utun interface and routes. It sends traffic only to
// OneXray's unprivileged loopback SOCKS listener.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"golang.org/x/sys/unix"
)

type relayOptions struct {
	socket    string
	uid       uint
	port      uint
	ipv6      bool
	bypassLAN bool
}

func main() {
	var opts relayOptions
	flag.StringVar(&opts.socket, "control-socket", "", "OneXray control socket")
	flag.UintVar(&opts.uid, "uid", 0, "UID of the OneXray process")
	flag.UintVar(&opts.port, "socks-port", 0, "OneXray loopback SOCKS port")
	flag.BoolVar(&opts.ipv6, "ipv6", false, "Route IPv6 traffic")
	flag.BoolVar(&opts.bypassLAN, "bypass-lan", false, "Use system routes for local networks")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, opts); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func serve(ctx context.Context, opts relayOptions) error {
	var routes []string
	if opts.bypassLAN {
		localNetworks, err := attachedNetworks()
		if err != nil {
			return fmt.Errorf("find local networks: %w", err)
		}
		routes, err = routesWithLANBypass(opts.ipv6, localNetworks)
		if err != nil {
			return fmt.Errorf("compute LAN bypass routes: %w", err)
		}
	}
	config, err := relayConfig(opts.port, opts.ipv6, routes)
	if err != nil {
		return err
	}
	return serveConfig(ctx, opts, config)
}

func serveConfig(ctx context.Context, opts relayOptions, config []byte) error {
	if os.Geteuid() != 0 {
		return errors.New("standalone TUN requires administrator privileges")
	}
	if opts.uid == 0 || opts.uid > uint(^uint32(0)) || !filepath.IsAbs(opts.socket) ||
		filepath.Clean(opts.socket) != opts.socket || opts.port < 1024 || opts.port > 65535 {
		return errors.New("invalid standalone TUN options")
	}

	control, err := connectToApp(ctx, opts.socket, uint32(opts.uid))
	if err != nil {
		return fmt.Errorf("connect to OneXray: %w", err)
	}
	defer control.Close()

	// EOF terminates the relay even when the GUI crashes. The connection
	// accepts no privileged commands and conveys no imported configuration.
	appExited := make(chan struct{})
	go func() {
		var unused [1]byte
		_, _ = control.Read(unused[:])
		close(appExited)
	}()

	parsed, err := core.LoadConfig("json", bytes.NewReader(config))
	if err != nil {
		return err
	}
	instance, err := core.New(parsed)
	if err != nil {
		return fmt.Errorf("start standalone TUN: %w", err)
	}

	if err := instance.Start(); err != nil {
		return errors.Join(err, instance.Close())
	}

	if err := sendStatus(control, "running"); err != nil {
		return errors.Join(err, instance.Close())
	}

	select {
	case <-ctx.Done():
	case <-appExited:
	}
	if err := instance.Close(); err != nil {
		return fmt.Errorf("close standalone TUN: %w", err)
	}
	_ = sendStatus(control, "stopped")
	return nil
}

func connectToApp(ctx context.Context, path string, uid uint32) (*net.UnixConn, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	connection, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	control := connection.(*net.UnixConn)
	raw, err := control.SyscallConn()
	if err != nil {
		control.Close()
		return nil, err
	}
	var credentials *unix.Xucred
	var credentialError error
	err = raw.Control(func(fd uintptr) {
		credentials, credentialError = unix.GetsockoptXucred(
			int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED,
		)
	})
	if err != nil || credentialError != nil {
		control.Close()
		return nil, errors.Join(err, credentialError)
	}
	if credentials.Uid != uid {
		control.Close()
		return nil, errors.New("unexpected OneXray control socket owner")
	}
	return control, nil
}

func sendStatus(connection *net.UnixConn, status string) error {
	if err := connection.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	_, err := io.WriteString(connection, status+"\n")
	return err
}

func relayConfig(port uint, ipv6 bool, routes []string) ([]byte, error) {
	gateways := []string{"198.18.0.1/15"}
	if routes == nil {
		routes = []string{"0.0.0.0/0"}
		if ipv6 {
			routes = append(routes, "::/0")
		}
	}
	if ipv6 {
		gateways = append(gateways, "fc00::1/64")
	}

	return json.Marshal(map[string]any{
		"log": map[string]string{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{
				"protocol": "tun",
				"settings": map[string]any{
					"mtu":                    1400,
					"gateway":                gateways,
					"autoSystemRoutingTable": routes,
					"autoOutboundsInterface": "",
				},
			},
		},
		"outbounds": []any{
			map[string]any{
				"protocol": "socks",
				"settings": map[string]any{
					"servers": []any{map[string]any{"address": "127.0.0.1", "port": port}},
				},
			},
		},
	})
}
