# type: ignore
# pyre-ignore-all-errors
# pyright: reportMissingImports=false
import socket
import ssl
import json
import os
import threading
import sys
import time
import gspread
from google.oauth2.service_account import Credentials
import subprocess

# Ports and Configurations
HTTPS_PORT = 443
HTTP_PORT = 80
SHEET_ID = "12B-eV1gieWnPXDc8ADgldRYBOc2P9no9lLQ3bbJPHSk"
CREDENTIALS_FILE = "club-attendance-490911-8e832164cf80.json"
GATEWAY_IP = "192.168.12.1"
SSID = "Attendance_Onboarding"
PASS = "RegisterMe"
INTERFACE = "wlan0"

def init_gsheets():
    """Initializes GSpread with the required scopes and returns the workbook object."""
    scope = ["https://spreadsheets.google.com/feeds", "https://www.googleapis.com/auth/drive"]
    creds = Credentials.from_service_account_file(CREDENTIALS_FILE, scopes=scope)
    client = gspread.authorize(creds)
    print("[*] Google Sheets connection established.")
    return client.open_by_key(SHEET_ID)

def handle_http_redirect(client_sock):
    """
    Acts as a Captive Portal hook.
    Any standard HTTP 80 request triggers a 302 redirect to our secure TLS boundary.
    """
    try:
        request = client_sock.recv(1024)
        if not request: return
        request_text = request.decode("utf-8", errors="ignore")
        headers = request_text.split("\r\n")
        path = headers[0].split(" ")[1] if len(headers[0].split(" ")) > 1 else "/"
        addr = client_sock.getpeername()

        if path == "/ca.crt":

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
                print("[!] ERROR: ca.crt not found on disk!")
                pass


        response = (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: https://attendance.portal/\r\n"
            b"Connection: close\r\n\r\n"
        )
        client_sock.sendall(response)
    except Exception as e:
        print(f"[!] HTTP error: {e}")
        pass
    finally:
        client_sock.close()

def http_redirect_server():
    """Binds to port 80 to catch initial connections from phones connecting to AP."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        sock.bind(("0.0.0.0", HTTP_PORT))
        sock.listen(200)
    except PermissionError:
        print(f"[!] Bind failed on port {HTTP_PORT}. Are you running as root?")
        sys.exit(1)
        
    while True:
        client_sock, _ = sock.accept()
        threading.Thread(target=handle_http_redirect, args=(client_sock,), daemon=True).start()

def handle_https_client(client_sock, all_values, pending_registrations):
    """
    Acts as the secure WebAuthn endpoint.
    Serves register.html and handles POST payload containing the Credential ID.
    """
    try:
        request_data: bytes = b""
        # Read the headers first
        while b"\r\n\r\n" not in request_data:
            chunk = client_sock.recv(1024)
            if not chunk: break
            request_data += chunk
            
        request_text: str = request_data.decode("utf-8", errors="ignore")
        if not request_text or "\r\n" not in request_text: return

        lines: list[str] = request_text.split("\r\n")
        first_line = lines[0].split(" ")
        if len(first_line) < 3: return
        
        method, path, _ = first_line
        addr = client_sock.getpeername()
        
        # Filter out binary probes or non-printable paths to keep logs clean
        if not all(c.isprintable() for c in path):
            return



        # Route 1: Serve Frontend HTML
        if method == "GET" and path == "/":

            try:
                with open("register.html", "rb") as f:
                    content = f.read()
            except FileNotFoundError:
                content = b"Portal not found."
            response = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html\r\n"
                b"Content-Length: " + str(len(content)).encode() + b"\r\n"
                b"Connection: close\r\n\r\n" + content
            )
            client_sock.sendall(response)

        # Route 2: Receive Biometric Payload (MUST be before catch-all)
        elif method == "POST" and path == "/register":
            content_length: int = 0
            for i in range(1, len(lines)):
                line: str = lines[i]
                if line.lower().startswith("content-length:"):
                    content_length = int(line.split(":")[1].strip())
                    break
            
            # Read remainder of the body bytes
            body_start = request_data.find(b"\r\n\r\n") + 4
            body = request_data[body_start:]
            while len(body) < content_length:
                chunk = client_sock.recv(1024)
                if not chunk: break
                body += chunk
                
            try:
                data = json.loads(body.decode("utf-8", errors="ignore"))
                roll_number = data.get("roll_number", "").strip().upper()
                raw_id = data.get("rawId")
                pub_key = data.get("attestationObject")

                row_idx = -1
                for idx, row in enumerate(all_values):
                    if len(row) > 1 and row[1].strip().upper() == roll_number:
                        row_idx = idx + 1
                        break
                
                if row_idx != -1:
                    pending_registrations[row_idx] = [raw_id, pub_key]
                    res_body = json.dumps({"success": True}).encode()
                    print(f"[+] Local Cache: Mapped Device ID to {roll_number} (Row {row_idx})")
                else:
                    res_body = json.dumps({"success": False, "message": "Roll Number not found in Master Database."}).encode()

                response = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: " + str(len(res_body)).encode() + b"\r\n"
                    b"Connection: close\r\n\r\n" + res_body
                )
                client_sock.sendall(response)
            except Exception as e:
                print(f"[!] Error processing registration: {e}")

        # Route 3: Serve CA Certificate over HTTPS
        elif method == "GET" and path == "/ca.crt":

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
            except FileNotFoundError:
                print("[!] ERROR: ca.crt not found on disk!")
                client_sock.sendall(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")

        # Route 4: Handle favicon to prevent browser hang
        elif path == "/favicon.ico":
            client_sock.sendall(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")

        # Route 5: Catch-all redirect for any other path (Captive Portal behavior)
        else:

            response = (
                b"HTTP/1.1 302 Found\r\n"
                b"Location: https://attendance.portal/\r\n"
                b"Connection: close\r\n\r\n"
            )
            client_sock.sendall(response)
                
    except Exception as e:
        pass
    finally:
        try:
            client_sock.shutdown(socket.SHUT_RDWR)
        except:
            pass
        client_sock.close()

def run_registration_server():
    print("[*] Starting Day 1 Registration Onboarding Module...")
    
    pending_registrations: dict[int, list[str]] = {}
    if os.path.exists("offline_registrations.json"):
        print("[*] Found previous offline state. Loading...")
        try:
            with open("offline_registrations.json", "r") as f:
                pending_registrations = {int(k): v for k, v in json.load(f).items()}
        except Exception as e:
            print(f"[!] Failed to load offline state: {e}")

    # 1. Database Connection (Pre-flight)
    try:
        print("[*] Pre-fetching DB prior to offline mode...")
        spreadsheet = init_gsheets()
        members_sheet = spreadsheet.worksheet("Members")
        all_values = members_sheet.get_all_values()
    except Exception as e:
        print(f"[!] Failed to connect to Google Sheets pre-flight: {e}")
        sys.exit(1)

    # 2. Hotspot Initialization
    print(f"[*] Starting Open Hotspot: {SSID} via open_hotspot.fish...")
    subprocess.run(["sudo", "./open_hotspot.fish", "--start", SSID])

    # 3. Spawn Redirector
    threading.Thread(target=http_redirect_server, daemon=True).start()

    # 4. Bind TLS
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
    except FileNotFoundError:
        print("[!] Server Certificates Not Found. Please run openssl to generate 'cert.pem' and 'key.pem'.")
        subprocess.run(["sudo", "./open_hotspot.fish", "--stop"])
        sys.exit(1)

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server_sock.bind(("0.0.0.0", HTTPS_PORT))
        server_sock.listen(200)
    except Exception as e:
        print(f"[!] Address Bind Failed: {e}")
        subprocess.run(["sudo", "./open_hotspot.fish", "--stop"])
        sys.exit(1)

    print("\n[*] Secure Registration Portal Running on https://attendance.portal/\n")

    def run_secure_client(client_sock):
        try:
            secure_sock = context.wrap_socket(client_sock, server_side=True)
            handle_https_client(secure_sock, all_values, pending_registrations)
        except ssl.SSLError:
            try: client_sock.close()
            except: pass
        except Exception:
            try: client_sock.close()
            except: pass

    try:
        while True:
            client_sock, addr = server_sock.accept()
            threading.Thread(target=run_secure_client, args=(client_sock,), daemon=True).start()
    except KeyboardInterrupt:
        print("\n[*] Shutting down Registration Server...")
        subprocess.run(["sudo", "./open_hotspot.fish", "--stop"])
        
        print("\n[*] Handed over to NM. Reconnecting Wi-Fi...")
        time.sleep(1)
        
        print(f"[*] Syncing {len(pending_registrations)} items to Google Sheets...")
        if pending_registrations:
            success = False
            for attempt in range(2):
                try:
                    spreadsheet = init_gsheets()
                    members_sheet = spreadsheet.worksheet("Members")
                    updates = []
                    for row_idx, data in pending_registrations.items():
                        updates.append({
                            'range': f'C{row_idx}:D{row_idx}',
                            'values': [data]
                        })
                    if updates:
                        members_sheet.batch_update(updates)
                    print("[+] Sync complete!")
                    if os.path.exists("offline_registrations.json"):
                        os.remove("offline_registrations.json")
                    success = True
                    break
                except Exception as e:
                    print(f"[!] Sync attempt {attempt + 1} failed: {e}")
                    if attempt == 0:
                        print("[*] Retrying in 5 seconds...")
                        time.sleep(5)
            
            if not success:
                print("[-] State saved on disk, will update on next run")
                with open("offline_registrations.json", "w") as f:
                    json.dump(pending_registrations, f)
        else:
            print("[-] No new registrations to sync.")
            
        time.sleep(1)
        sys.exit(0)

if __name__ == "__main__":
    run_registration_server()