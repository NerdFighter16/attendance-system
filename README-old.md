<style>
    body { font-family: "Times New Roman", Times, serif; font-size: 12pt; }

    /* New Grid Styling */
    .image-grid {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        gap: 15px;
        margin: 20px 0;
    }
    .image-grid figure {
        width: 45%; /* Forces a 2x2 grid */
        margin: 0;
        text-align: center;
        page-break-inside: avoid; /* Prevents splitting across PDF pages */
    }
    .image-grid img {
        width: 100%;
        height: auto;
        border-radius: 4px;
        box-shadow: 0 2px 4px rgba(0,0,0,0.1); /* Optional: adds a nice academic border */
    }
    .image-grid figcaption {
        font-style: italic;
        font-size: 11pt;
        color: #555;
        margin-top: 8px;
    }
</style>

# CN Project: Fast Attendance Tracking System

## Submitted By

                       Aryan Roy, 23MAB0A18
                       Maths and  Computing

---

## 1. Brief Description

This project represents a complete implementation of a wireless network appliance designed for secure attendance tracking. Unlike a simple web application, this system operates at multiple layers of the TCP/IP stack — from raw 802.11 Access Point management at the physical layer, through IP routing and NAT at the network layer, to custom HTTP/1.1 parsing at the application layer — to provide a hardware-anchored authentication environment.

The core server is built entirely on **Python's `socket` and `ssl` modules** without any web framework. It manually binds TCP sockets on ports 80, 443, and 8080, constructs and parses raw HTTP byte streams, and upgrades plain TCP connections to TLS using a self-signed PKI certificate chain.

By combining **WebAuthn (FIDO2)** for biometric security with a **Token Bucket** congestion control algorithm, **iptables-based DNAT** for captive portal interception, and **DNS hijacking** via dnsmasq, the system solves the problem of "proxy attendance" on a local network while demonstrating practical application of concepts from Kurose & Ross (Chapters 2–5).

### Network Topology

### Protocol Interaction (WebAuthn Flow)

<figure>
  <img src="images/architecture_flowchart2.png" alt="Data Flow Architecture" width="100%">
  <figcaption>Data Flow Architecture (OSI Model Routing)</figcaption>
</figure>

<figure>
  <img src="images/architecture_flowchart1.png" alt="Data Flow Architecture" width="100%">
  <figcaption>Data Flow Architecture (OSI Model Routing)</figcaption>
</figure>

---

## 2. Design of modules and algorithms using pseudocode

### Algorithm: Token Bucket Congestion Control (Transport Layer)

This ensures that authenticated clients consume bandwidth fairly without causing bufferbloat on the 2.4GHz radio.

```text
CLASS TrafficShaper
    SET burst_limit = 2MB
    SET fill_rate = 500KB/s
    SET available_tokens = burst_limit
    SET lock = Mutex()                        // Thread safety for concurrent access

    ON PACKET_RECV(size):
        ACQUIRE lock
        elapsed = currentTime - lastUpdate
        available_tokens += elapsed * fill_rate  // Refill based on wall clock
        available_tokens = MIN(available_tokens, burst_limit)  // Cap at burst
        lastUpdate = currentTime

        WHILE size > available_tokens:
            RELEASE lock
            SLEEP 5ms                         // Yield CPU, allow other threads
            ACQUIRE lock
            // Re-check after sleep

        available_tokens -= size
        RELEASE lock
        FORWARD_PACKET()
END CLASS
```

### Multi-Port Socket Server Architecture

The system runs three concurrent TCP listeners, each on a different port, using daemon threads:

```text
FUNCTION main():
    // Phase 1: Bind all ports
    SPAWN Thread → http_redirect_server()     // Port 80
    SPAWN Thread → token_bucket_proxy()       // Port 8080
    run_tls_server()                          // Port 443 (main thread)


// ─── PORT 80: Captive Portal Redirect ───────────────────────
FUNCTION http_redirect_server():
    sock = TCP_SOCKET(IPv4, STREAM)
    SET sock.REUSEADDR = 1
    BIND sock TO 0.0.0.0:80
    LISTEN(backlog=200)

    LOOP FOREVER:
        client, addr = ACCEPT(sock)
        SPAWN Thread → handle_http(client)

FUNCTION handle_http(client):
    raw_bytes = RECV(client, 1024)
    // Manual HTTP/1.1 parsing: split on \r\n, extract "GET /path HTTP/1.1"
    request_line = raw_bytes.SPLIT("\r\n")[0]
    method, path, version = request_line.SPLIT(" ")

    IF path == "/ca.crt":
        READ file "ca.crt" into cert_bytes
        SEND "HTTP/1.1 200 OK" + cert_bytes
    ELSE:
        SEND "HTTP/1.1 302 Found\r\nLocation: https://attendance.portal/"
    CLOSE client


// ─── PORT 443: TLS-Secured Application Server ───────────────
FUNCTION run_tls_server():
    context = TLS_CONTEXT(SERVER)
    context.LOAD_CERT("cert.pem", "key.pem")

    sock = TCP_SOCKET(IPv4, STREAM)
    BIND sock TO 0.0.0.0:443
    LISTEN(backlog=200)

    LOOP FOREVER:
        raw_client, addr = ACCEPT(sock)
        SPAWN Thread:
            // TLS Handshake: ServerHello → Certificate → KeyExchange
            secure_client = context.WRAP_SOCKET(raw_client, server_side=True)

            // Read HTTP-over-TLS until header boundary
            buffer = EMPTY
            WHILE "\r\n\r\n" NOT IN buffer:
                buffer += RECV(secure_client, 1024)

            // Parse method and path from first line
            method, path = PARSE_REQUEST_LINE(buffer)

            // For POST: read body using Content-Length header
            IF method == "POST":
                content_length = EXTRACT_HEADER("Content-Length")
                body = buffer[AFTER_HEADER_BOUNDARY:]
                WHILE LEN(body) < content_length:
                    body += RECV(secure_client, 1024)

            // Route to handler based on path
            ROUTE(method, path, body) → "/", "/register", "/verify", ...

            SHUTDOWN(secure_client, BOTH)
            CLOSE(secure_client)


// ─── PORT 8080: Bandwidth-Shaped TCP Proxy ──────────────────
FUNCTION token_bucket_proxy(authenticated_ips):
    sock = TCP_SOCKET(IPv4, STREAM)
    BIND sock TO 0.0.0.0:8080
    LISTEN(backlog=200)

    LOOP FOREVER:
        client, addr = ACCEPT(sock)
        IF addr.IP IN authenticated_ips:
            SPAWN Thread → shaped_relay(client, target="127.0.0.1:3128")
        ELSE:
            CLOSE client                       // Reject unauthenticated

FUNCTION shaped_relay(client, target):
    target_sock = TCP_CONNECT(target)
    sockets = [client, target_sock]

    LOOP FOREVER:
        ready = SELECT(sockets)               // I/O multiplex: block until data ready
        FOR EACH sock IN ready:
            TrafficShaper.WAIT_AND_CONSUME(4096)   // Block until tokens available
            data = RECV(sock, 4096)
            IF data IS EMPTY: RETURN           // Connection closed (FIN received)
            IF sock == client: SEND(target_sock, data)
            ELSE:              SEND(client, data)
```

## 3. Program code (Very important modules)

### Secure Socket Listener (TLS Upgrade)

This snippet shows the manual binding and TLS wrapping of raw TCP sockets. The `wrap_socket()` call performs the full TLS handshake (ServerHello, Certificate, KeyExchange) before any application data is exchanged.

```python
def run_secure_server():
    master_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    master_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    master_sock.bind(("0.0.0.0", 443))
    master_sock.listen(200)
    
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("cert.pem", "key.pem")

    while True:
        raw_client, addr = master_sock.accept()
        # Upgrade raw TCP to TLS encrypted stream
        secure_conn = context.wrap_socket(raw_client, server_side=True)
        threading.Thread(target=handle_request, args=(secure_conn,), daemon=True).start()
```

### Manual HTTP Request Parsing (No Framework)

Since no web framework is used, HTTP requests are parsed directly from the raw byte stream. This demonstrates the text-based structure of HTTP/1.1 as described in RFC 2616 — request line, headers delimited by `\r\n`, and body separated by a blank line.

```python
def handle_tls_client(client_sock):
    # Phase 1: Accumulate bytes until the HTTP header boundary
    request_data = b""
    while b"\r\n\r\n" not in request_data:
        chunk = client_sock.recv(1024)
        if not chunk: break
        request_data += chunk

    # Phase 2: Parse the request line  "GET /path HTTP/1.1\r\n"
    request_text = request_data.decode("utf-8", errors="ignore")
    lines = request_text.split("\r\n")
    method, path, _ = lines[0].split(" ")

    # Phase 3: For POST, extract Content-Length and read exact body bytes
    if method == "POST":
        content_length = 0
        for line in lines[1:]:
            if line.lower().startswith("content-length:"):
                content_length = int(line.split(":")[1].strip())
        body = request_data[request_data.find(b"\r\n\r\n") + 4:]
        while len(body) < content_length:
            body += client_sock.recv(1024)
        data = json.loads(body.decode())

    # Phase 4: Construct raw HTTP response
    response_body = json.dumps({"success": True}).encode()
    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(response_body)).encode() + b"\r\n"
        b"Connection: close\r\n\r\n" + response_body
    )
    client_sock.sendall(response)
    client_sock.shutdown(socket.SHUT_RDWR)
    client_sock.close()
```

---

## 4. Screenshots of the client-server program working

<div class="image-grid">
  <figure class="landscape">
    <img src="images/Backend_Database.png" alt="Backend Database">
    <figcaption>Backend Database.png</figcaption>
  </figure>

  <figure class="landscape">
    <img src="images/Server_Output.png" alt="Server Output">
    <figcaption>Server Output.png</figcaption>
  </figure>
  
  <figure class="portrait">
    <img src="images/Registration_Client.jpg" alt="Registration - Client">
    <figcaption>Registration - Client.jpg</figcaption>
  </figure>

  <figure class="portrait">
    <img src="images/Attendance_Client.jpg" alt="Attendance - Client">
    <figcaption>Attendance - Client.jpg</figcaption>
  </figure>
</div>

---

## 5. Test Log and Evidence

| No. | Test Objective | Procedure | Result |
| :--- | :--- | :--- | :--- |
| 1 | L2 Connectivity | Connect phone to SSID "Attendance_System" | Successful IP allocation (192.168.12.x) |
| 2 | L3 Interception | Open browser to any random HTTP site | 302 Redirect to attendance.portal triggered |
| 3 | L7 Verification | Input Roll Number and scan Fingerprint | Signature verified, Sheets updated in real-time |
| 4 | Traffic Shaping | Run speedtest on authenticated device | Bandwidth capped at exactly 500KB/s |

---

## 6. Learning Outcomes

1. **Lower-level Socket Programming**: Gained practical experience with `socket.bind()`, `socket.listen()`, `socket.accept()`, and `socket.recv()` for building multi-port TCP servers, including manual HTTP/1.1 request and response construction without any web framework.
2. **TLS/SSL and PKI**: Understood the TLS handshake process by creating a private Certificate Authority, generating server certificates, and using `ssl.SSLContext.wrap_socket()` to upgrade raw TCP connections to encrypted streams.
3. **Linux Networking and Traffic Control**: Applied `iptables` DNAT rules for captive portal interception, NAT masquerading for internet passthrough, and DNS hijacking — all core Network Layer (Layer 3) concepts.
4. **Congestion Control Algorithms**: Implemented the Token Bucket algorithm as a practical traffic shaper, connecting theoretical concepts from Kurose & Ross Chapter 3 (Transport Layer) to real bandwidth enforcement.
5. **Concurrent Server Design**: Used Python's `threading` module with daemon threads to handle multiple simultaneous clients without blocking the main accept loop, understanding the trade-offs between thread-per-connection and I/O multiplexing (`select()`).
6. **Hardware Coordination**: Managed wireless 802.11 radio states, `hostapd` configuration, and NetworkManager handovers for seamless AP creation and teardown on Linux.

## 7. References

1. RFC 2616: Hypertext Transfer Protocol — HTTP/1.1. IETF, 1999.
2. RFC 5246: The Transport Layer Security (TLS) Protocol Version 1.2. IETF, 2008.
3. W3C WebAuthn Level 3 Specification — Web Authentication API.
4. Kurose, J.F. and Ross, K.W., *Computer Networking: A Top-Down Approach*, 8th Edition, Pearson, 2021. (Chapters 2–5: Application, Transport, Network, and Link Layers).
5. Linux Netfilter/Iptables Documentation, netfilter.org.
6. Python `ssl` Module Documentation — TLS/SSL wrapper for socket objects.
7. Python `socket` Module Documentation — Low-level networking interface.
8. gspread API Documentation — Google Sheets API wrapper for Python.
