# socket_core.py — Custom Multi-Port Socket Server Core
# This module contains ALL hand-written socket, TLS, and HTTP parsing logic.
# Everything here is raw socket programming — no frameworks, no abstractions.
#
# Ports bound:
#   Port 80  (HTTP)  — Captive portal redirector + CA certificate server
#   Port 443 (HTTPS) — TLS-wrapped application endpoints (WebAuthn, registration)
#   Port 8080        — Token-bucket shaped TCP proxy for authenticated clients
#
# Key concepts:
#   - Manual HTTP/1.1 request parsing from raw byte streams
#   - SSL/TLS context wrapping of accepted TCP connections
#   - Multi-threaded concurrent client handling via daemon threads
#   - Token Bucket algorithm for mathematical bandwidth shaping

import socket
import ssl
import json
import threading
import time
import os
import select

# ──────────────────────────────────────────────────────────────
# SECTION 1: Token Bucket — Transport Layer Congestion Control
# ──────────────────────────────────────────────────────────────

class TokenBucket:
    """
    Mathematical rate limiter using the Token Bucket algorithm.
    Tokens accumulate at 'fill_rate' bytes/sec up to 'capacity'.
    A packet can only be forwarded if enough tokens are available.
    """
    def __init__(self, capacity_bytes, fill_rate_bytes):
        self.capacity = float(capacity_bytes)       # Max burst size
        self.fill_rate = float(fill_rate_bytes)      # Sustained rate (bytes/sec)
        self.tokens = float(capacity_bytes)          # Start full
        self.last_fill = time.time()
        self.lock = threading.Lock()

    def consume(self, amount):
        """Try to consume 'amount' tokens. Returns True if allowed, False if rate-limited."""
        with self.lock:
            now = time.time()
            elapsed = now - self.last_fill
            # Refill tokens based on elapsed time
            self.tokens += elapsed * self.fill_rate
            if self.tokens > self.capacity:
                self.tokens = self.capacity
            self.last_fill = now

            if self.tokens >= amount:
                self.tokens -= amount
                return True
            return False

    def wait_and_consume(self, amount):
        """Blocking consume — spins until tokens are available."""
        while not self.consume(amount):
            time.sleep(0.005)  # 5ms yield to prevent busy-wait CPU burn


# Global shaper: 2MB burst, 500KB/s sustained
global_bucket = TokenBucket(2 * 1024 * 1024, 500 * 1024)


# ──────────────────────────────────────────────────────────────
# SECTION 2: HTTP Redirect Server — Port 80
# Catches all inbound HTTP traffic (via iptables DNAT) and
# either serves the CA certificate or redirects to HTTPS.
# ──────────────────────────────────────────────────────────────

def handle_http_redirect(client_sock, log_fn=None):
    """
    Handles a single HTTP client on port 80.
    1. Reads the raw TCP byte stream.
    2. Manually parses the HTTP/1.1 request line to extract the path.
    3. If path is /ca.crt → serves the CA certificate as a binary download.
    4. Otherwise → sends a 302 redirect to https://attendance.portal/
    """
    try:
        request = client_sock.recv(1024)
        if not request:
            return
        request_text = request.decode("utf-8", errors="ignore")
        headers = request_text.split("\r\n")
        # Parse "GET /path HTTP/1.1" — extract the path component
        path = headers[0].split(" ")[1] if len(headers[0].split(" ")) > 1 else "/"

        if path == "/ca.crt":
            # Serve the Root CA certificate for client-side trust installation
            try:
                with open("ca.crt", "rb") as f:
                    content = f.read()
                response = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/x-x509-ca-cert\r\n"
                    b"Content-Disposition: attachment; filename=\"attendance_ca.crt\"\r\n"
                    b"Content-Length: " + str(len(content)).encode() + b"\r\n"
                    b"Connection: close\r\n\r\n" + content
                )
                client_sock.sendall(response)
                return
            except FileNotFoundError:
                pass

        # Default: 302 redirect all HTTP → HTTPS
        response = (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: https://attendance.portal/\r\n"
            b"Connection: close\r\n\r\n"
        )
        client_sock.sendall(response)
    except Exception:
        pass
    finally:
        client_sock.close()


def http_redirect_server():
    """
    Binds a TCP socket to port 80 and spawns a thread per connection.
    This is the entry point for all captive portal interceptions —
    iptables DNAT rewrites all outbound :80 traffic to hit this server.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 80))
    sock.listen(200)

    while True:
        client_sock, _ = sock.accept()
        threading.Thread(
            target=handle_http_redirect,
            args=(client_sock,),
            daemon=True
        ).start()


# ──────────────────────────────────────────────────────────────
# SECTION 3: HTTPS/TLS Server — Port 443
# Accepts raw TCP connections, wraps them in TLS, then
# manually parses HTTP/1.1 requests over the encrypted stream.
# ──────────────────────────────────────────────────────────────

def handle_tls_client(client_sock, handler_fn, *handler_args):
    """
    Reads the full HTTP request from a TLS-wrapped socket.
    1. Accumulates bytes until the header delimiter \\r\\n\\r\\n is found.
    2. Splits the first line to get METHOD, PATH, VERSION.
    3. For POST requests, extracts Content-Length and reads the body.
    4. Delegates to handler_fn for application-level routing.
    """
    try:
        # Phase 1: Read headers (accumulate until \r\n\r\n)
        request_data = b""
        while b"\r\n\r\n" not in request_data:
            chunk = client_sock.recv(1024)
            if not chunk:
                break
            request_data += chunk

        if not request_data:
            return

        request_text = request_data.decode("utf-8", errors="ignore")
        lines = request_text.split("\r\n")
        method, path, _ = lines[0].split(" ")

        # Phase 2: For POST, read the body using Content-Length
        body = None
        if method == "POST":
            content_length = 0
            for line in lines[1:]:
                if line.lower().startswith("content-length:"):
                    content_length = int(line.split(":")[1].strip())
                    break
            body = request_data[request_data.find(b"\r\n\r\n") + 4:]
            while len(body) < content_length:
                chunk = client_sock.recv(1024)
                if not chunk:
                    break
                body += chunk

        # Phase 3: Delegate to application handler
        handler_fn(client_sock, method, path, body, *handler_args)

    except Exception:
        pass
    finally:
        try:
            client_sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        client_sock.close()


def create_tls_context(certfile="cert.pem", keyfile="key.pem"):
    """Creates and returns a server-side TLS context loaded with our PKI certificate."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return context


def run_tls_server(context, handler_fn, *handler_args):
    """
    Main HTTPS accept loop on port 443.
    1. Binds a raw TCP socket to 0.0.0.0:443
    2. Accepts connections in an infinite loop
    3. For each connection, spawns a daemon thread that:
       a. Wraps the raw socket in TLS (SSL handshake)
       b. Passes the encrypted socket to handle_tls_client
    """
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(("0.0.0.0", 443))
    server_sock.listen(200)

    def wrap_and_dispatch(raw_sock):
        try:
            secure_sock = context.wrap_socket(raw_sock, server_side=True)
            handle_tls_client(secure_sock, handler_fn, *handler_args)
        except ssl.SSLError:
            try:
                raw_sock.close()
            except Exception:
                pass

    while True:
        client_sock, addr = server_sock.accept()
        threading.Thread(
            target=wrap_and_dispatch,
            args=(client_sock,),
            daemon=True
        ).start()


# ──────────────────────────────────────────────────────────────
# SECTION 4: Token-Bucket TCP Proxy — Port 8080
# Authenticated IPs get their traffic forwarded through this
# shaped proxy. Each 4KB chunk must acquire tokens first.
# ──────────────────────────────────────────────────────────────

def process_shaped_stream(client_sock, target_port=3128):
    """
    Bidirectional TCP relay with token bucket rate limiting.
    1. Connects to a local target (e.g., Squid proxy on port 3128).
    2. Uses select() to multiplex reads from both client and target.
    3. Before forwarding each 4KB chunk, acquires tokens from the global bucket.
    """
    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        target.connect(("127.0.0.1", target_port))
        sockets = [client_sock, target]
        while True:
            readable, _, _ = select.select(sockets, [], [])
            for sock in readable:
                # Rate limit: block until tokens available
                global_bucket.wait_and_consume(4096)
                data = sock.recv(4096)
                if not data:
                    return  # Connection closed

                if sock is client_sock:
                    target.sendall(data)
                else:
                    client_sock.sendall(data)
    except Exception:
        pass
    finally:
        for s in [client_sock, target]:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            s.close()


def token_bucket_proxy_server(authenticated_ips):
    """
    Listens on port 8080. Only forwards traffic for IPs
    in the authenticated set through the shaped relay.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 8080))
    sock.listen(200)

    while True:
        client, addr = sock.accept()
        if addr[0] in authenticated_ips:
            threading.Thread(
                target=process_shaped_stream,
                args=(client,),
                daemon=True
            ).start()
        else:
            client.close()


# ──────────────────────────────────────────────────────────────
# SECTION 5: HTTP Response Helpers
# Utility functions for constructing raw HTTP/1.1 responses
# ──────────────────────────────────────────────────────────────

def send_html(sock, content):
    """Send an HTML response with proper Content-Length header."""
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: " + str(len(content)).encode() + b"\r\n"
        b"Connection: close\r\n\r\n" + content
    )
    sock.sendall(response)


def send_json(sock, data_dict, status=200):
    """Serialize a dict to JSON and send as HTTP response."""
    body = json.dumps(data_dict).encode()
    status_text = "200 OK" if status == 200 else f"{status} Error"
    response = (
        f"HTTP/1.1 {status_text}\r\n".encode() +
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"Connection: close\r\n\r\n" + body
    )
    sock.sendall(response)


def send_redirect(sock, location="https://attendance.portal/"):
    """Send a 302 redirect."""
    response = (
        b"HTTP/1.1 302 Found\r\n"
        b"Location: " + location.encode() + b"\r\n"
        b"Connection: close\r\n\r\n"
    )
    sock.sendall(response)
