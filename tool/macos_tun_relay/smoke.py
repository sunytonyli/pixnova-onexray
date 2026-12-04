"""Exercise the relay and restore routes on an isolated macOS runner."""

import contextlib
import os
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import time
import threading
from pathlib import Path

from lan_fixture import LAN_MARKER, lan_fixture

IPV4 = "203.0.113.77"
IPV6 = "2001:db8::77"
MARKER = b"onexray-standalone-tun-ok"
DNS_QUESTION = b"\x0bone-xray-ci\x07example\x00\x00\x01\x00\x01"
DNS_QUERY = b"\x93\x82\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + DNS_QUESTION
DNS_REPLY = (
    b"\x93\x82\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
    + DNS_QUESTION
    + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04\xc0\x00\x02\x0a"
)


class SocksFixture(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        assert self.rfile.read(3) == b"\x05\x01\x00"
        self.wfile.write(b"\x05\x00")
        version, command, _, address_type = self.rfile.read(4)
        assert version == 5
        if address_type == 3:
            size = self.rfile.read(1)[0]
            destination = self.rfile.read(size).decode("ascii")
        else:
            family, size = {1: (socket.AF_INET, 4), 4: (socket.AF_INET6, 16)}[address_type]
            destination = socket.inet_ntop(family, self.rfile.read(size))
        port = int.from_bytes(self.rfile.read(2), "big")
        if command == 3:
            self.dns()
            return
        scoped = getattr(self.server, "scoped_domain", None)
        if scoped is not None and destination == scoped[0]:
            assert command == 1 and port == scoped[1]
            self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            assert self.rfile.read(5) == b"hello"
            self.wfile.write(b"direct")
            return
        assert command == 1 and destination in (IPV4, IPV6) and port == 18765
        self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        assert self.rfile.readline() == b"GET /check HTTP/1.1\r\n"
        while self.rfile.readline() not in (b"", b"\r\n"):
            pass
        self.wfile.write(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
            + str(len(MARKER)).encode()
            + b"\r\n\r\n"
            + MARKER
        )

    def dns(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
            relay.bind(("127.0.0.1", 0))
            relay.settimeout(5)
            port = relay.getsockname()[1]
            self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", port))
            data, address = relay.recvfrom(4096)
            expected = b"\x00\x00\x00\x01" + socket.inet_aton(IPV4) + b"\x00\x35"
            assert data == expected + DNS_QUERY
            relay.sendto(expected + DNS_REPLY, address)
            self.rfile.read(1)


def interface(destination):
    family = ["-inet6"] if ":" in destination else []
    route = subprocess.run(
        ["/sbin/route", "-n", "get", *family, destination],
        check=False,
        capture_output=True,
        text=True,
    )
    return next(
        (line.split()[-1] for line in route.stdout.splitlines() if "interface:" in line),
        None,
    )


def check_http(destination):
    host = f"[{destination}]" if ":" in destination else destination
    assert subprocess.check_output([
        "/usr/bin/curl", "--noproxy", "*", "-fsS", "--max-time", "3",
        f"http://{host}:18765/check",
    ]) == MARKER


def check_dns():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as resolver:
        resolver.settimeout(4)
        resolver.sendto(DNS_QUERY, (IPV4, 53))
        reply, addr = resolver.recvfrom(4096)
        assert addr == (IPV4, 53) and reply == DNS_REPLY


def assert_restored(original):
    for destination, expected in original.items():
        assert interface(destination) == expected, f"Route not restored: {destination}"


def exercise(binary, full, path, port, listener, lan, local_routes, scoped):
    common = {"control": path, "uid": str(os.geteuid()), "socks_port": str(port)}
    command = ["sudo", "-n", "/usr/bin/env"]
    if full:
        command += [binary, "--ipv6"]
        if lan is not None:
            command.append("--bypass-lan")
        if scoped is not None:
            with socket.socket() as port_probe:
                port_probe.bind(("127.0.0.1", 0))
                dns_port = port_probe.getsockname()[1]
            command += [f"--direct-dns-port={dns_port}", f"--direct-dns-domain={scoped[0]}"]
        for key, value in common.items():
            flag = "control-socket" if key == "control" else key.replace("_", "-")
            command += ["--" + flag, value]
    else:
        command += [f"ONEXRAY_TEST_{key.upper()}={value}" for key, value in common.items()]
        command += [binary, "-test.run", "^TestRelayControlFileDescriptor$", "-test.v"]
    with subprocess.Popen(command) as relay:
        connection, _ = listener.accept()
        with connection, connection.makefile("rb") as status:
            connection.settimeout(10)
            assert status.readline() == b"running\n"
            assert (interface(IPV4) or "").startswith("utun")
            check_http(IPV4)
            if full:
                assert (interface(IPV6) or "").startswith("utun")
                check_http(IPV6)
                check_dns()
            if scoped is not None:
                check_scoped_domain(*scoped, dns_port)
            elif lan is not None:
                assert_restored(local_routes)
                name, http_port, answers = lan
                reply = subprocess.check_output([
                    "/usr/bin/curl", "--ipv4", "--noproxy", "*", "-fsS",
                    "--max-time", "6", f"http://{name}:{http_port}/",
                ])
                assert reply == LAN_MARKER and answers, "LAN DNS or HTTP did not go direct"
                print("Private IPv4/IPv6 routes and local DNS/HTTP fixture bypassed TUN")
            # Treat app crash and normal disconnect identically at the relay.
            connection.shutdown(socket.SHUT_WR)
            assert status.readline() == b"stopped\n"
        assert relay.wait(timeout=10) == 0


def check_scoped_domain(name, port, dns_port):
    response = subprocess.check_output([
        "/usr/bin/dig", "@127.0.0.1", "-p", str(dns_port),
        "+short", "+time=2", "+tries=1", name, "A",
    ], text=True)
    assert response.strip().startswith("198.18."), f"Scoped listener returned {response!r}"
    resolver_info = subprocess.check_output(["/usr/sbin/scutil", "--dns"], text=True)
    print("\n".join(block for block in resolver_info.split("resolver #") if name in block))
    # Use the OS resolver. An opaque TCP exchange carries no Host header or SNI.
    address = socket.getaddrinfo(name, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    assert address.startswith(("198.18.",)), f"Expected a synthetic DNS address, got {address}"
    with socket.create_connection((address, port), timeout=4) as client:
        client.sendall(b"hello")
        assert client.recv(6) == b"direct"
    print("macOS scoped DNS recovered the direct domain for opaque TCP")

def main():
    binary = sys.argv[1]
    full = "--full" in sys.argv[2:]
    bypass = "--bypass-lan" in sys.argv[2:]
    scoped_dns = "--scoped-dns" in sys.argv[2:]
    assert full or not bypass
    assert not scoped_dns or bypass
    original = {destination: interface(destination) for destination in (IPV4, IPV6, "default")}
    assert original[IPV4] and original["default"]
    local_routes = {
        destination: interface(destination)
        for destination in ("10.242.45.76", "172.31.27.78", "192.168.99.87", "fdff::53")
    } if bypass else {}
    with (
        tempfile.TemporaryDirectory(dir="/private/tmp", prefix="oxtun.") as temp,
        lan_fixture() if bypass else contextlib.nullcontext() as lan,
    ):
        path = str(Path(temp) / "control")
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), SocksFixture) as server:
            scoped = (lan[0], lan[1]) if scoped_dns else None
            server.scoped_domain = scoped
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.bind(path)
                    listener.listen(1)
                    listener.settimeout(12)
                    exercise(binary, full, path, server.server_address[1], listener, lan, local_routes, scoped)
                if scoped is not None:
                    for _ in range(20):
                        restored = socket.getaddrinfo(scoped[0], scoped[1], socket.AF_INET, socket.SOCK_STREAM)
                        if restored and restored[0][4][0] == "192.168.251.77":
                            break
                        time.sleep(0.2)
                    else:
                        raise AssertionError("Original local DNS was not restored")
                    print("Original macOS DNS scope restored")
            finally:
                server.shutdown()
                assert_restored(original | local_routes)
    if full:
        print("Default IPv4/IPv6 forwarding and DNS UDP through TUN/SOCKS passed; original routes restored")
    else:
        print("TUN to SOCKS fixture passed; test route restored after control socket EOF")


if __name__ == "__main__":
    main()
