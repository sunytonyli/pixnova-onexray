"""A scoped macOS resolver and HTTP server for the disposable runner."""

import contextlib
import http.server
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path


LAN_ADDRESS = "192.168.251.77"
LAN_MARKER = b"pixnova-lan-direct"


@contextlib.contextmanager
def lan_fixture():
    label = "pixnova-ci-" + uuid.uuid4().hex[:8]
    name = label + ".lan"
    question = bytes([len(label)]) + label.encode() + b"\x03lan\x00\x00\x01\x00\x01"
    answers = []

    class DNSHandler(socketserver.BaseRequestHandler):
        def handle(self):
            data, server = self.request
            if not data[12:].startswith(question):
                return
            answers.append(self.client_address[0])
            reply = (
                data[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1, 0, 0)
                + question + b"\xc0\x0c\x00\x01\x00\x01"
                + struct.pack("!IH", 0, 4) + socket.inet_aton(LAN_ADDRESS)
            )
            server.sendto(reply, self.client_address)

    class HTTPHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(LAN_MARKER)))
            self.end_headers()
            self.wfile.write(LAN_MARKER)

    def root(*args, **options):
        return subprocess.run(["sudo", "-n", *args], check=True, **options)

    resolver_dir = Path("/etc/resolver")
    resolver_file = resolver_dir / name
    had_resolver_dir = resolver_dir.is_dir()
    root("/sbin/ifconfig", "lo0", "inet", LAN_ADDRESS, "netmask", "255.255.255.255", "alias")
    try:
        with (
            tempfile.TemporaryDirectory() as temp,
            socketserver.UDPServer((LAN_ADDRESS, 0), DNSHandler) as dns,
            http.server.HTTPServer((LAN_ADDRESS, 0), HTTPHandler) as web,
        ):
            fixture_file = Path(temp) / name
            dns_port = dns.server_address[1]
            fixture_file.write_text(
                f"nameserver {LAN_ADDRESS}\nport {dns_port}\nsearch_order 200000\n"
            )
            root("/bin/mkdir", "-p", str(resolver_dir))
            root("/usr/bin/install", "-m", "0644", str(fixture_file), str(resolver_file))
            try:
                for server in (dns, web):
                    threading.Thread(target=server.serve_forever, daemon=True).start()
                try:
                    for _ in range(20):
                        if name in subprocess.check_output(["/usr/sbin/scutil", "--dns"], text=True):
                            break
                        time.sleep(0.25)
                    else:
                        raise AssertionError("macOS did not load fixture resolver")
                    yield name, web.server_address[1], answers
                finally:
                    for server in (dns, web):
                        server.shutdown()
            finally:
                root("/bin/rm", "-f", str(resolver_file))
    finally:
        if not had_resolver_dir and resolver_dir.is_dir():
            subprocess.run(["sudo", "-n", "/bin/rmdir", str(resolver_dir)], check=False)
        root("/sbin/ifconfig", "lo0", "inet", LAN_ADDRESS, "-alias")
