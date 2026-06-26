import socket
import ssl
import time
import threading
import json
import sys
import queue
import gspread
import subprocess
from google.oauth2.service_account import Credentials

SHEET_ID = "12B-eV1gieWnPXDc8ADgldRYBOc2P9no9lLQ3bbJPHSk"
CREDENTIALS_FILE = "club-attendance-490911-8e832164cf80.json"
HTTPS_PORT = 443
HTTP_PORT = 80
GATEWAY_IP = "192.168.12.1" # Default fallback

# Asynchronous batch queue for GSheets
update_queue = queue.Queue()
# Simple cache for member IDs
member_cache = set()
last_cache_update = 0

# Persistence for One-Tap login
ID_MAPPING_FILE = "id_mapping.json"
try:
    with open(ID_MAPPING_FILE, "r") as f:
        ip_to_id = json.load(f)
except (FileNotFoundError, json.JSONDecodeError):
    ip_to_id = {}

class HotspotManager:
    def __init__(self, interface="wlan0", ssid="Team_Attendance", password="VerifyMe"):
        self.interface = interface
        self.ssid = ssid
        self.password = password

    def start(self):
        try:
            print(f"[*] Initializing OPEN Hotspot: {self.ssid} (2.4GHz)...")
            # 1. Clean up old connections to ensure a fresh start
            subprocess.run(["sudo", "nmcli", "con", "delete", self.ssid], capture_output=True)
            
            # 2. Create a robust AP profile manually (Predictable and Stable)
            print("[*] Creating 2.4GHz Open AP profile...")
            cmd = [
                "sudo", "nmcli", "con", "add", "type", "wifi", "ifname", self.interface, 
                "con-name", self.ssid, "autoconnect", "yes", "ssid", self.ssid, 
                "mode", "ap", "802-11-wireless.band", "bg", "ipv4.method", "shared"
            ]
            subprocess.run(cmd, check=True)
            
            # 3. Security: Set to OPEN (no password)
            subprocess.run(["sudo", "nmcli", "con", "mod", self.ssid, "wifi-sec.key-mgmt", "none"], check=True)
            
            # 4. Final activation
            subprocess.run(["sudo", "nmcli", "con", "up", self.ssid], check=True)
            
            # 5. Setup Routing (VPN Bypass)
            time.sleep(3) 
            res = subprocess.run(["ip", "-o", "-f", "inet", "addr", "show", self.interface], 
                                 capture_output=True, text=True)
            if res.stdout:
                parts = res.stdout.split()
                ip_addr = parts[3].split('/')[0]
                subnet = parts[3]
                
                global GATEWAY_IP
                GATEWAY_IP = ip_addr
                print(f"[*] Gateway IP detected as: {GATEWAY_IP}")
                
                print(f"[*] Securing Routing for {subnet}...")
                subprocess.run(["sudo", "ip", "rule", "add", "to", subnet, "lookup", "main", "priority", "40"])
            
            # TCP Congestion Control
            subprocess.run(["sudo", "tc", "qdisc", "replace", "dev", self.interface, "root", "fq_codel"], capture_output=True)
            print("[SUCCESS] Hotspot is active.")
        except Exception as e:
            print(f"[!] Hotspot Error: {e}")

class RadarTracker:
    def __init__(self, rows=5, cols=5):
        self.rows = rows
        self.cols = cols
        self.active_clients = {}
        self.lock = threading.Lock()
        
    def add_client(self, ip, student_id=None):
        with self.lock:
            self.active_clients[ip] = student_id or "Anonymous"
            self.render()

    def remove_client(self, ip):
        with self.lock:
            if ip in self.active_clients:
                del self.active_clients[ip]
            self.render()
            
    def render(self):
        sys.stdout.write("\033[H\033[J")
        sys.stdout.write("\033[1;36m=== TERMINAL RADAR ===\033[0m\n\n")
        
        clients = list(self.active_clients.items())
        idx = 0
        for r in range(self.rows):
            line = ""
            for c in range(self.cols):
                if idx < len(clients):
                    ip, identifier = clients[idx]
                    display = f"{identifier[:8]}:{ip.split('.')[-1]}"
                    line += f"\033[1;32m[{display:^12}]\033[0m "
                    idx += 1
                else:
                    line += f"\033[1;30m[{'Empty':^12}]\033[0m "
            sys.stdout.write(line + "\n\n")
        sys.stdout.flush()

def gsheet_worker():
    """Background worker that continuously flushes local attendances to Sheets"""
    global member_cache, last_cache_update
    while True:
        try:
            scope = ["https://spreadsheets.google.com/feeds", "https://www.googleapis.com/auth/drive"]
            creds = Credentials.from_service_account_file(CREDENTIALS_FILE, scopes=scope)
            client = gspread.authorize(creds)
            spreadsheet = client.open_by_key(SHEET_ID)
            sheet = spreadsheet.sheet1
            
            # --- Member Whitelist Management ---
            try:
                member_sheet = spreadsheet.worksheet("Members")
            except gspread.WorksheetNotFound:
                member_sheet = spreadsheet.add_worksheet(title="Members", rows=100, cols=2)
                member_sheet.update_cell(1, 1, "Member IDs")
                member_sheet.update_cell(1, 2, "Name")

            # Refresh member cache every 5 minutes
            if time.time() - last_cache_update > 300:
                members_raw = member_sheet.get_all_values()
                member_cache = {row[0] for row in members_raw[1:] if row}
                last_cache_update = time.time()

            # --- Attendance Processing ---
            items = []
            while not update_queue.empty():
                items.append(update_queue.get())
                
            if items:
                # Sheet Formatting: Freeze Header and Student ID Column
                try:
                    sheet.freeze(rows=1, cols=1)
                except Exception: pass

                all_values = sheet.get_all_values()
                if not all_values:
                    sheet.append_row(["Student ID"])
                    all_values = [["Student ID"]]
                    
                headers = all_values[0]
                today_str = time.strftime("%d-%b")
                
                # Expand Schema horizon if new date
                if today_str not in headers:
                    headers.append(today_str)
                    sheet.update_cell(1, len(headers), today_str)
                
                col_index = headers.index(today_str) + 1
                student_rows = {row[0]: idx+1 for idx, row in enumerate(all_values) if row}
                
                # Process the batched attendance
                for ip, student_id in items:
                    # Logic: If ID is in cache, log as present. Otherwise, log as "GUEST"
                    status = "Present" if student_id in member_cache else "GUEST"
                    
                    if student_id not in student_rows:
                        new_row = [student_id] + [""] * (len(headers) - 1)
                        new_row[col_index-1] = status
                        sheet.append_row(new_row)
                        student_rows[student_id] = len(student_rows) + 1
                    else:
                        row_idx = student_rows[student_id]
                        sheet.update_cell(row_idx, col_index, status)
        except gspread.exceptions.APIError as e:
            if "403" in str(e):
                print("\n[CRITICAL] Google Sheets API is DISABLED in your Google Cloud Project.")
                print("Please ENABLE it here: https://console.developers.google.com/apis/api/sheets.googleapis.com/overview?project=1059885135983")
                print("The server will retry in 30 seconds...\n")
            else:
                print(f"[!] GSheets API Error: {e}")
        except Exception as e:
            import traceback
            print(f"[!] GSheets Worker Error: {e}")
            traceback.print_exc()
        time.sleep(30) # Batch process every 30 seconds

def handle_http_client(client_sock):
    """Answers CPD checks (generate_204, captive.apple.com) and forces browser to open portal"""
    try:
        raw_request = client_sock.recv(1024)
        request_text = raw_request.decode("utf-8", errors="ignore")
        if not request_text or "\r\n" not in request_text: return
        
        lines = request_text.split("\r\n")
        first_line = lines[0].split(" ")
        if len(first_line) < 2: return
        
        method, path = first_line[0], first_line[1]
        addr = client_sock.getpeername()

        # BYPASS REDIRECT for CA Certificate Download (Must be HTTP)
        if path == "/ca.crt":
            try:
                with open("ca.crt", "rb") as f:
                    cert_content = f.read()
                response = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/x-x509-ca-cert\r\n"
                    b"Content-Length: " + str(len(cert_content)).encode() + b"\r\n"
                    b"Connection: close\r\n\r\n" + cert_content
                )
                client_sock.sendall(response)
            except FileNotFoundError:
                client_sock.sendall(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")
            return


        
        # Respond with 302 Redirect pointing to our secure TLS boundary
        response = (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: https://attendance.portal/\r\n"
            b"Connection: close\r\n\r\n"
        )
        client_sock.sendall(response)
    except Exception as e:
        if "reset" not in str(e).lower():
            print(f"[!] HTTP error: {e}")
    finally:
        client_sock.close()

def http_redirect_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", HTTP_PORT))
        sock.listen(200)
    except PermissionError:
        print(f"Port {HTTP_PORT} permission denied. Run as root.")
        return
        
    while True:
        client_sock, _ = sock.accept()
        threading.Thread(target=handle_http_client, args=(client_sock,), daemon=True).start()

def handle_https_client(client_sock, addr, radar):
    ip = addr[0]
    radar.add_client(ip)
    try:
        request_data = b""
        while b"\r\n\r\n" not in request_data:
            chunk = client_sock.recv(1024)
            if not chunk: break
            request_data += chunk
            
        request_text = request_data.decode("utf-8", errors="ignore")
        if not request_text: return

        lines = request_text.split("\r\n")
        method, path, _ = lines[0].split(" ")

        # Serve Frontend with One-Tap Injection
        if method == "GET" and path == "/":
            try:
                with open("portal.html", "rb") as f:
                    content = f.read()
                
                # Zero-Input Logic: If we recognize the IP, pre-fill it!
                known_id = ip_to_id.get(ip, "")
                content = content.replace(b"{{PREFILLED_ID}}", known_id.encode())
            except FileNotFoundError:
                content = b"Portal not found."
                
            response = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html\r\n"
                b"Content-Length: " + str(len(content)).encode() + b"\r\n"
                b"Connection: close\r\n\r\n" + content
            )
            client_sock.sendall(response)
            
        # Handle WebAuth Payload (MUST be before catch-all)
        elif method == "POST" and path == "/auth":
            content_length = 0
            for line in lines[1:]:
                if line.lower().startswith("content-length:"):
                    content_length = int(line.split(":")[1].strip())
                    break
            
            body_start = request_data.find(b"\r\n\r\n") + 4
            body = request_data[body_start:]
            while len(body) < content_length:
                chunk = client_sock.recv(1024)
                if not chunk: break
                body += chunk
                
            try:
                data = json.loads(body.decode("utf-8", errors="ignore"))
                student_id = data.get("student_id", "Unknown")
                radar.add_client(ip, student_id)
                
                # Check against cache for UI feedback
                is_member = student_id in member_cache
                
                # One-Tap Persistence: Save device-to-ID mapping
                if is_member and ip not in ip_to_id:
                    ip_to_id[ip] = student_id
                    with open(ID_MAPPING_FILE, "w") as f:
                        json.dump(ip_to_id, f)

                # Append to asynchronous queue
                update_queue.put((ip, student_id))
                
                resp_status = "success" if is_member else "guest"
                response_body = json.dumps({"status": resp_status}).encode()
                response = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: " + str(len(response_body)).encode() + b"\r\n"
                    b"Connection: close\r\n\r\n" + response_body
                )
                client_sock.sendall(response)
            except json.JSONDecodeError:
                pass

        # Handle favicon
        elif path == "/favicon.ico":
            client_sock.sendall(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n")

        # Catch-all redirect
        else:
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
        time.sleep(1)
        radar.remove_client(ip)

def start_server():
    radar = RadarTracker()
    radar.render()
    
    # Initialize separate daemons handling UI rendering overhead and external network I/O
    threading.Thread(target=gsheet_worker, daemon=True).start()
    threading.Thread(target=http_redirect_server, daemon=True).start()
    
    # Start Hotspot Integration
    HotspotManager().start()
    
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
    except FileNotFoundError:
        sys.stdout.write("\033[H\033[J")
        print("Server Certificates Not Found.")
        print("Run: openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes")
        sys.exit(1)
        
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server_sock.bind(("0.0.0.0", HTTPS_PORT))
        server_sock.listen(200)
    except PermissionError:
        print(f"Port {HTTPS_PORT} permission denied. Run as root.")
        sys.exit(1)

    def wrap_and_handle(sock, address, r):
        try:
            secure_client_sock = context.wrap_socket(sock, server_side=True)
            handle_https_client(secure_client_sock, address, r)
        except ssl.SSLError:
            sock.close()

    try:
        while True:
            client_sock, addr = server_sock.accept()
            # Direct socket handover to threading model - offload TLS handshake!
            threading.Thread(
                target=wrap_and_handle,
                args=(client_sock, addr, radar),
                daemon=True
            ).start()
    except KeyboardInterrupt:
        sys.stdout.write("\033[2J\033[H")
        print("Server Halted.")

if __name__ == "__main__":
    start_server()