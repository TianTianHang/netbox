"""Isolated CI endpoints. The response identifies the actual tunnel source."""

import socket
import socketserver
import sys
import threading


class HTTP(socketserver.StreamRequestHandler):
    def handle(self):
        # Health probes only open a connection. SOCKS clients send a greeting.
        self.connection.settimeout(5)
        first = self.rfile.read(1)
        if first == b"\x05":
            methods = self.rfile.read(self.rfile.read(1)[0])
            if 0 not in methods:
                return
            self.wfile.write(b"\x05\x00")
            request = self.rfile.read(10)
            if request[:4] != b"\x05\x01\x00\x01":
                return
            if socket.inet_ntoa(request[4:8]) not in ("203.0.113.10", "203.0.113.11"):
                return
            if int.from_bytes(request[8:], "big") != 8080:
                return
            # Terminate the test request here, never dial an arbitrary address.
            self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
            first = self.rfile.read(1)
        if first != b"G":
            return
        while self.rfile.readline(4096) not in (b"", b"\r\n"):
            pass
        self.wfile.write(b"HTTP/1.0 200 OK\r\n\r\n" + self.client_address[0].encode())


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
    if sys.argv[1] == "host":
        serve(socketserver.ThreadingTCPServer, "0.0.0.0", 18081, HTTP)
        serve(socketserver.UDPServer, "0.0.0.0", 18081, Echo)
    else:
        serve(socketserver.ThreadingTCPServer, "0.0.0.0", 8080, HTTP)
        serve(socketserver.ThreadingTCPServer, "10.42.0.1", 1080, HTTP)
        serve(socketserver.UDPServer, "10.42.0.1", 53, DNS)
        serve(socketserver.UDPServer, "203.0.113.10", 53, DNS)
    threading.Event().wait()
