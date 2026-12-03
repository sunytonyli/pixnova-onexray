"""Exercise the privileged relay with exactly one route and a local fixture."""

import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

TARGET = "203.0.113.77"
MARKER = b"onexray-standalone-tun-ok"


class SocksFixture(socketserver.StreamRequestHandler):
    def handle(self):
        if self.rfile.read(3) != b"\x05\x01\x00":
            raise ValueError("Unexpected SOCKS greeting")
        self.wfile.write(b"\x05\x00")
        if self.rfile.read(4) != b"\x05\x01\x00\x01":
            raise ValueError("Expected a SOCKS5 IPv4 connection")
        destination = socket.inet_ntoa(self.rfile.read(4))
        port = int.from_bytes(self.rfile.read(2), "big")
        if destination != TARGET or port != 18765:
            raise ValueError(f"Unexpected destination {destination}:{port}")
        self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        if self.rfile.readline() != b"GET /check HTTP/1.1\r\n":
            raise ValueError("Unexpected HTTP request")
        while self.rfile.readline() not in (b"", b"\r\n"):
            pass
        self.wfile.write(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
            + str(len(MARKER)).encode()
            + b"\r\n\r\n"
            + MARKER
        )


def interface(destination):
    route = subprocess.check_output(["/sbin/route", "-n", "get", destination], text=True)
    return next(line.split()[-1] for line in route.splitlines() if "interface:" in line)


def main():
    original, default = interface(TARGET), interface("default")
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="oxtun.") as temp:
        path = str(Path(temp) / "control")
        with socketserver.TCPServer(("127.0.0.1", 0), SocksFixture) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path)
                listener.listen(1)
                listener.settimeout(12)
                command = [
                    "sudo", "-n", "/usr/bin/env",
                    f"ONEXRAY_TEST_CONTROL={path}",
                    f"ONEXRAY_TEST_UID={os.geteuid()}",
                    f"ONEXRAY_TEST_SOCKS_PORT={server.server_address[1]}",
                    sys.argv[1], "-test.run", "^TestRelayControlFileDescriptor$", "-test.v",
                ]
                with subprocess.Popen(command) as relay:
                    connection, _ = listener.accept()
                    with connection, connection.makefile("rb") as status:
                        connection.settimeout(15)
                        assert status.readline() == b"running\n"
                        assert interface(TARGET).startswith("utun")
                        assert interface("default") == default
                        result = subprocess.check_output([
                            "/usr/bin/curl", "--noproxy", "*", "-fsS", "--max-time", "10",
                            f"http://{TARGET}:18765/check",
                        ])
                        assert result == MARKER
                        connection.shutdown(socket.SHUT_WR)
                        assert status.readline() == b"stopped\n"
                    assert relay.wait(timeout=10) == 0
            server.shutdown()
    assert interface(TARGET) == original
    assert interface("default") == default
    print("TUN → SOCKS → HTTP fixture passed; test route restored after control socket EOF")


if __name__ == "__main__":
    main()
