"""Isolated CI endpoints. The response identifies the actual tunnel source."""

import http.client
import socket
import socketserver
import sys
import threading


class HTTP(socketserver.StreamRequestHandler):
    def handle(self):
        # Health probes only open a connection. SOCKS clients send a greeting.
        self.connection.settimeout(5)
        target = None
        first = self.rfile.read(1)
        if first == b"\x05":
            methods = self.rfile.read(self.rfile.read(1)[0])
            if 0 not in methods:
                return
            self.wfile.write(b"\x05\x00")
            request = self.rfile.read(10)
            if request[:4] != b"\x05\x01\x00\x01":
                return
            target = socket.inet_ntoa(request[4:8])
            if target not in ("203.0.113.10", "203.0.113.11"):
                return
            if int.from_bytes(request[8:], "big") != 8080:
                return
            # Terminate the test request here, never dial an arbitrary address.
            self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
            first = self.rfile.read(1)
        if first != b"G":
            return
        request_line = first + self.rfile.readline(4096)
        while self.rfile.readline(4096) not in (b"", b"\r\n"):
            pass
        body = self.client_address[0]
        if target and request_line.startswith(b"GET /target "):
            body = target
        self.wfile.write(b"HTTP/1.0 200 OK\r\n\r\n" + body.encode())


def check_reuse():
    # A client may reuse the same local endpoint for different remote IPs.
    # The peer reports the address from SOCKS CONNECT, independent of HTTP Host.
    source = ("192.0.2.1", 24081)
    for target in ("203.0.113.11", "203.0.113.10"):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            conn.settimeout(3)
            conn.bind(source)
            print(f"TCP reuse {source} -> {target}:8080", flush=True)
            conn.connect((target, 8080))
            conn.sendall(b"GET /target HTTP/1.0\r\n\r\n")
            with http.client.HTTPResponse(conn) as response:
                response.begin()
                actual = response.read().decode()
                if response.status != 200 or actual != target:
                    raise RuntimeError(f"expected SOCKS target {target}, got {actual}")
    print("TCP source port reuse passed")


class Relay(socketserver.StreamRequestHandler):
    """Only accept one SOCKS5 destination, reachable on an isolated veth."""
    def handle(self):
        self.connection.settimeout(5)
        if self.client_address[0] != "10.98.1.2":
            return
        if self.rfile.read(3) != bytes.fromhex("050100"):
            return
        self.wfile.write(bytes.fromhex("0500"))
        address = socket.inet_aton("203.0.113.14") + (8080).to_bytes(2, "big")
        if self.rfile.read(10) != bytes.fromhex("05010001") + address:
            return
        with socket.create_connection(("203.0.113.14", 8080), timeout=3) as origin:
            self.wfile.write(bytes.fromhex("05000001") + bytes(6))
            # This test only issues HTTP GET without a request body.
            for _ in range(64):
                line = self.rfile.readline(4096)
                if not line:
                    return
                origin.sendall(line)
                if line == b"\\r\\n":
                    break
            while data := origin.recv(4096):
                self.wfile.write(data)
            print(f"SOCKS CONNECT from {self.client_address[0]} to 203.0.113.14:8080", flush=True)


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        end = data.index(0, 12) + 5
        answer = (data[:2] + bytes.fromhex("8180 0001 0001 0000 0000")
                  + data[12:end] + bytes.fromhex("c00c 0001 0001 00000001 0004")
                  + socket.inet_aton(self.client_address[0]))
        sock.sendto(answer, self.client_address)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def serve(server, address, port, handler):
    listener = server((address, port), handler)
    threading.Thread(target=listener.serve_forever, daemon=True).start()


if __name__ == "__main__":
    if sys.argv[1] == "reuse":
        check_reuse()
        sys.exit(0)
    if sys.argv[1] == "relay":
        serve(socketserver.ThreadingTCPServer, "10.43.0.1", 1081, Relay)
    elif sys.argv[1] == "origin":
        serve(socketserver.ThreadingTCPServer, "203.0.113.14", 8080, HTTP)
    elif sys.argv[1] == "host":
        serve(socketserver.ThreadingTCPServer, "0.0.0.0", 18081, HTTP)
        serve(socketserver.UDPServer, "0.0.0.0", 18081, Echo)
    else:
        serve(socketserver.ThreadingTCPServer, "0.0.0.0", 8080, HTTP)
        serve(socketserver.ThreadingTCPServer, "10.42.0.1", 1080, HTTP)
        serve(socketserver.UDPServer, "10.42.0.1", 53, DNS)
        serve(socketserver.UDPServer, "203.0.113.10", 53, DNS)
    threading.Event().wait()
