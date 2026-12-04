//go:build darwin

// The relay owns the utun interface and routes. It sends traffic only to
// OneXray's unprivileged loopback SOCKS listener.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"golang.org/x/sys/unix"
)

type relayOptions struct {
	socket     string
	uid        uint
	port       uint
	ipv6       bool
	bypassLAN  bool
	dnsPort    uint
	dnsDomains []string
}

func main() {
	var opts relayOptions
	flag.StringVar(&opts.socket, "control-socket", "", "OneXray control socket")
	flag.UintVar(&opts.uid, "uid", 0, "UID of the OneXray process")
	flag.UintVar(&opts.port, "socks-port", 0, "OneXray loopback SOCKS port")
	flag.BoolVar(&opts.ipv6, "ipv6", false, "Route IPv6 traffic")
	flag.BoolVar(&opts.bypassLAN, "bypass-lan", false, "Use system routes for local networks")
	flag.UintVar(&opts.dnsPort, "direct-dns-port", 0, "Scoped DNS loopback port")
	flag.Func("direct-dns-domain", "Domain and subdomains resolved locally", func(domain string) error {
		if !validDNSDomain(domain) {
			return errors.New("invalid direct DNS domain")
		}
		opts.dnsDomains = append(opts.dnsDomains, domain)
		return nil
	})
	flag.Parse()
	if (opts.dnsPort == 0) != (len(opts.dnsDomains) == 0) ||
		(opts.dnsPort != 0 && (opts.dnsPort < 1024 || opts.dnsPort > 65535 || opts.dnsPort == opts.port)) {
		fmt.Fprintln(os.Stderr, "invalid scoped DNS options")
		os.Exit(1)
	}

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
	config, err := relayConfigFor(opts, routes)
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

	closeDNS, err := startScopedDNS(ctx, opts)
	if err != nil {
		return errors.Join(err, instance.Close())
	}
	if err := sendStatus(control, "running"); err != nil {
		return errors.Join(err, closeDNS(), instance.Close())
	}

	select {
	case <-ctx.Done():
	case <-appExited:
	}
	if err := errors.Join(closeDNS(), instance.Close()); err != nil {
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

func relayConfigFor(opts relayOptions, routes []string) ([]byte, error) {
	port, ipv6 := opts.port, opts.ipv6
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

	config := map[string]any{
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
	}
	if len(opts.dnsDomains) > 0 {
		addScopedDNS(config, opts)
	}
	return json.Marshal(config)
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validDNSDomain(domain string) bool {
	if len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// The resolver serves only the selected suffixes. Its short-lived synthetic
// IP identifies the name to this relay, which forwards the name to the GUI's
// SOCKS listener. Only the unprivileged core dials the actual destination.
func addScopedDNS(config map[string]any, opts relayOptions) {
	inbounds := config["inbounds"].([]any)
	tun := inbounds[0].(map[string]any)
	tun["sniffing"] = map[string]any{
		"enabled": true, "metadataOnly": true, "destOverride": []string{"fakedns"},
	}
	config["inbounds"] = append(inbounds, map[string]any{
		"tag": "direct-list-dns-in", "protocol": "dokodemo-door",
		"listen": "127.0.0.1", "port": opts.dnsPort,
		"settings": map[string]any{"address": "127.0.0.1", "port": 53, "network": "tcp,udp"},
	})
	domains := make([]string, 0, len(opts.dnsDomains))
	for _, domain := range opts.dnsDomains {
		domains = append(domains, "domain:"+domain)
	}
	strategy := "UseIPv4"
	pools := []any{map[string]any{"ipPool": "198.18.128.0/17", "poolSize": 16384}}
	if opts.ipv6 {
		pools = append(pools, map[string]any{"ipPool": "2001:2:1::/48", "poolSize": 16384})
		strategy = "UseIP"
	}
	config["fakedns"] = pools
	config["dns"] = map[string]any{
		"queryStrategy": strategy,
		"servers":       []any{map[string]any{"address": "fakedns", "domains": domains}},
	}
	config["outbounds"] = append(config["outbounds"].([]any), map[string]any{
		"tag": "direct-list-dns-out", "protocol": "dns",
		"settings": map[string]any{
			"rules": []any{
				map[string]any{"action": "hijack", "domain": domains, "qType": "1,28"},
				map[string]any{"action": "return", "domain": domains},
				map[string]any{"action": "return", "rCode": 5},
			},
		},
	})
	config["routing"] = map[string]any{
		"rules": []any{map[string]any{
			"inboundTag": []string{"direct-list-dns-in"}, "outboundTag": "direct-list-dns-out",
		}},
	}
}

// SCDynamicStore owns the keys for the lifetime of scutil's session, including
// unexpected exit. No /etc/resolver entry or global DNS setting is replaced.
func startScopedDNS(ctx context.Context, opts relayOptions) (func() error, error) {
	if len(opts.dnsDomains) == 0 {
		return func() error { return nil }, nil
	}
	cmd := exec.CommandContext(ctx, "/usr/sbin/scutil")
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		_ = input.Close()
		return nil, err
	}
	stop := func() error {
		_ = input.Close()
		if err := cmd.Wait(); err != nil && ctx.Err() == nil {
			return fmt.Errorf("close macOS DNS scope: %w", err)
		}
		return nil
	}
	var commands strings.Builder
	session := rand.Text()
	for index, domain := range opts.dnsDomains {
		_, _ = fmt.Fprintf(&commands, `d.init
d.add ServerAddresses * 127.0.0.1
d.add ServerPort # %d
d.add SupplementalMatchDomains * %s
d.add SupplementalMatchOrders * # 1
d.add SupplementalMatchDomainsNoSearch # 1
d.add Options pixnova-direct
add State:/Network/Service/pixnova-%s-%d/DNS temporary
`, opts.dnsPort, domain, session, index)
	}
	if _, err := io.WriteString(input, commands.String()); err != nil {
		return nil, errors.Join(err, stop())
	}
	matchPort := regexp.MustCompile(fmt.Sprintf(`(?m)^\s*port\s*:\s*%d\s*$`, opts.dnsPort))
	domainField := regexp.MustCompile(`(?m)^\s*domain\s*:\s*(\S+)\s*$`)
	verify, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for verify.Err() == nil {
		out, err := exec.CommandContext(verify, "/usr/sbin/scutil", "--dns").Output()
		if err == nil {
			scopes := make(map[string]bool)
			for _, block := range strings.Split(string(out), "resolver #") {
				domain := domainField.FindStringSubmatch(block)
				if len(domain) == 2 && matchPort.MatchString(block) && strings.Contains(block, "pixnova-direct") {
					scopes[domain[1]] = true
				}
			}
			if len(scopes) == len(opts.dnsDomains) {
				return stop, nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return nil, errors.Join(errors.New("macOS did not activate the direct DNS scope"), stop())
}
