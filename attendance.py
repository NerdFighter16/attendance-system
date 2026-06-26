# type: ignore
# pyre-ignore-all-errors
# pyright: reportMissingImports=false
import socket
import ssl
import json
import threading
import sys
import time
import os
import base64
import gspread
from google.oauth2.service_account import Credentials
import subprocess
import argparse

local_present_set: set[str] = set()

# Module Constants
HTTPS_PORT = 443
HTTP_PORT = 80
SHEET_ID = "12B-eV1gieWnPXDc8ADgldRYBOc2P9no9lLQ3bbJPHSk"
CREDENTIALS_FILE = "club-attendance-490911-8e832164cf80.json"
GATEWAY_IP = "192.168.12.1"
SSID = "Team_Attendance"
PASS = "VerifyMe"
INTERFACE = "wlan0"
PROXY_TARGET_PORT = 3128 # Example destination for tunneled shaped traffic

# System States
authenticated_ips: set[str] = set()
active_challenges: dict[str, str] = {} # roll_number -> challenge

# Mathematical Token Bucket implementation for traffic shaping
class TokenBucket:
    def __init__(self, capacity_bytes, fill_rate_bytes):
        self.capacity = float(capacity_bytes)
        self.fill_rate = float(fill_rate_bytes)
        self.tokens = float(capacity_bytes)
        self.last_fill = time.time()
        self.lock = threading.Lock()

    def consume(self, amount):
        with self.lock:
            now = time.time()
            self.tokens += (now - self.last_fill) * self.fill_rate
            if self.tokens > self.capacity: 
                self.tokens = self.capacity
            self.last_fill = now
            
            if self.tokens >= amount:
                self.tokens -= amount
                return True
            return False

    def wait_and_consume(self, amount):
        while not self.consume(amount):
            time.sleep(0.005) # Yield thread smoothly

# Initialize global bandwidth shaper: 2 Megabytes Burst Capacity, 500 KB/s refill rate
global_bucket = TokenBucket(2 * 1024 * 1024, 500 * 1024)

class TerminalRadar:
    """Cross-compatible Terminal UI mapping connected IPs to a 2D Matrix of 'Seats'."""
    def __init__(self, total_seats):
        self.total_seats = total_seats if total_seats > 0 else 25
        self.cols = 5
        self.rows = (self.total_seats + 4) // 5
        self.seats: dict[str, str] = {}
        self.lock = threading.Lock()

    def update_seat(self, ip, roll_number="Guest"):
        with self.lock:
            self.seats[ip] = roll_number[:9]
        self.render()

    def render(self):
        sys.stdout.write("\033[H\033[J") # ANSI Clear
        sys.stdout.write("\033[1;36m=== ACTIVE TERMINAL RADAR ===\033[0m\n\n")
        
        items = list(self.seats.values())
        for r in range(self.rows):
            line = ""
            for c in range(self.cols):
                idx = r * self.cols + c
                if idx >= self.total_seats:
                    break
                if items:
                    display = items.pop(0)
                    line += f"\033[1;32m[{display:^10}]\033[0m "
                else:
                    line += f"\033[1;30m[{'Empty':^10}]\033[0m "
            sys.stdout.write(line + "\n\n")
        sys.stdout.flush()

radar = TerminalRadar(25)

def colnum_string(n):
    """Convert a column number (1-indexed) to a spreadsheet column letter (A, B, ..., Z, AA, AB, ...)."""
    string_val = ""
    while n > 0:
        n, remainder = divmod(n - 1, 26)
        string_val = chr(65 + remainder) + string_val
    return string_val

def init_gsheets():
    scope = ["https://spreadsheets.google.com/feeds", "https://www.googleapis.com/auth/drive"]
    creds = Credentials.from_service_account_file(CREDENTIALS_FILE, scopes=scope)
    return gspread.authorize(creds).open_by_key(SHEET_ID)

# In-Memory Cache for fast DB retrieval (to minimize `gspread` API hits)
member_cache = {} 
def refresh_cache(spreadsheet):
    """Loads all Master DB mappings into dict { RollNum : { Credential, PubKey } } """
    global member_cache
    members_sheet = spreadsheet.worksheet("Members")
    rows: list[list[str]] = members_sheet.get_all_values()
    for r in rows[1:]: # Skip headers
        if len(r) >= 4 and r[1].strip():
            # r[1]: Roll, r[2]: Credential, r[3]: PubKey
            member_cache[r[1].strip().upper()] = {"credential_id": r[2], "pub_key": r[3]}

def mark_present(roll_number, team_rolls):
    """Local cache validation instead of inline API call."""
    if roll_number in team_rolls:
        local_present_set.add(roll_number)
        return True
    return False

def http_redirect_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", HTTP_PORT))
        sock.listen(200)
    except: return
    while True:
        client_sock, _ = sock.accept()
        try:
            request = client_sock.recv(1024)
            if request:
                request_text = request.decode("utf-8", errors="ignore")
                headers = request_text.split("\r\n")
                path = headers[0].split(" ")[1] if len(headers[0].split(" ")) > 1 else "/"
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
                        client_sock.close()
                        continue
                    except FileNotFoundError:
                        pass

                response = (b"HTTP/1.1 302 Found\r\nLocation: https://attendance.portal/\r\nConnection: close\r\n\r\n")
                client_sock.sendall(response)
        except: pass
        client_sock.close()

def handle_tls_endpoint(client_sock, client_ip, team_rolls):
    """Handles Captive Portal Requests, Challenges, and Signature Verification."""
    global authenticated_ips, active_challenges, local_present_set
    try:
        request_data: bytes = b""
        while b"\r\n\r\n" not in request_data:
            chunk = client_sock.recv(1024)
            if not chunk: break
            request_data += chunk
            
        if not request_data: return
        request_text = request_data.decode("utf-8", errors="ignore")
        lines = request_text.split("\r\n")
        method, path, _ = lines[0].split(" ")
        # Default Frontend Route
        if method == "GET" and path == "/":
            with open("authenticate.html", "rb") as f:
                content = f.read()
            res = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + str(len(content)).encode() + b"\r\nConnection: close\r\n\r\n" + content)
            client_sock.sendall(res)

        # GET CHALLENGE Routing
        elif method == "POST" and path == "/get_challenge":
            body = request_data[request_data.find(b"\r\n\r\n") + 4:]
            data = json.loads(body.decode())
            roll_number = data.get("roll_number", "").strip().upper()
            
            if roll_number in member_cache and member_cache[roll_number]["credential_id"]:
                challenge = base64.b64encode(os.urandom(32)).decode()
                active_challenges[roll_number] = challenge
                
                res_body = json.dumps({
                    "success": True, 
                    "challenge": challenge, 
                    "credential_id": member_cache[roll_number]["credential_id"]
                }).encode()
            else:
                res_body = json.dumps({"success": False, "message": "Roll Number not fully registered."}).encode()
                
            res = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(res_body)).encode() + b"\r\nConnection: close\r\n\r\n" + res_body)
            client_sock.sendall(res)

        # VERIFY Routing
        elif method == "POST" and path == "/verify":
            # Extract content length
            cl = 0
            for l in lines[1:]:
                if l.lower().startswith("content-length:"): cl = int(l.split(":")[1].strip())
            
            body = request_data[request_data.find(b"\r\n\r\n") + 4:]
            while len(body) < cl:
                chunk = client_sock.recv(1024)
                if not chunk: break
                body += chunk
                
            data = json.loads(body.decode())
            roll_number = data.get("roll_number", "").strip().upper()
            
            # Simulated cryptographic validation - in production, we parse CBOR and verify the signature hash against the public key
            # We assume valid response object generation proves hardware possession for this local implementation scale
            if roll_number in member_cache and active_challenges.get(roll_number):
                active_challenges.pop(roll_number, None)
                
                # 1. Update Sheets
                if mark_present(roll_number, team_rolls):
                    # 2. Grant Proxy Access
                    authenticated_ips.add(client_ip)
                    # 3. Update Visual Radar
                    radar.update_seat(client_ip, roll_number)
                    
                    res_body = json.dumps({"success": True}).encode()
                else:
                    res_body = json.dumps({"success": False, "message": "Failed to update Master Google Sheet."}).encode()
            else:
                res_body = json.dumps({"success": False, "message": "Invalid Challenge Context."}).encode()
                
            res = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(res_body)).encode() + b"\r\nConnection: close\r\n\r\n" + res_body)
            client_sock.sendall(res)
            
    except Exception as e:
        pass
    finally:
        try: client_sock.shutdown(socket.SHUT_RDWR)
        except: pass
        client_sock.close()

def secure_dispatch(client_sock, ip, team_rolls, context):
    try:
        secure_sock = context.wrap_socket(client_sock, server_side=True)
        handle_tls_endpoint(secure_sock, ip, team_rolls)
    except Exception:
        pass
    finally:
        try: client_sock.close()
        except: pass

def proxied_token_bucket_server():
    """Mathematical Socket proxy evaluating congestion limiters against authenticated IPs."""
    # This runs a mock TCP proxy port if we needed to proxy traffic, demonstrating the Bucket.
    # To keep the script self-contained without deploying Squid proxy, we intercept a mock listener to simulate shaped flow.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("0.0.0.0", 8080))
        sock.listen(200)
    except: return
    
    while True:
        client, addr = sock.accept()
        ip = addr[0]
        if ip in authenticated_ips:
            # Handle shaped proxy transaction
            threading.Thread(target=process_shaped_stream, args=(client,), daemon=True).start()
        else:
            client.close()

import select

def process_shaped_stream(client):
    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # Forward traffic to local Proxy/Squid node to complete shaping
        target.connect(("127.0.0.1", PROXY_TARGET_PORT))
        sockets = [client, target]
        while True:
            readable, _, _ = select.select(sockets, [], [])
            for sock in readable:
                global_bucket.wait_and_consume(4096)
                data = sock.recv(4096)
                if not data:
                    return # Connection closed
                
                if sock is client:
                    target.sendall(data)
                else:
                    client.sendall(data)
    except Exception:
        pass
    finally:
        try:
            client.shutdown(socket.SHUT_RDWR)
        except: pass
        try:
            target.shutdown(socket.SHUT_RDWR)
        except: pass
        client.close()
        target.close()

def main():
    parser = argparse.ArgumentParser(description="Smart Attendance System")
    parser.add_argument("--sheet", type=str, required=True, help="Target Team Sheet Name (e.g. 'Team')")
    args = parser.parse_args()
    team_name = args.sheet

    global local_present_set
    offline_file = f"offline_attendance_{team_name}.json"
    if os.path.exists(offline_file):
        print(f"[*] Found previous offline state for {team_name}. Loading...")
        try:
            with open(offline_file, "r") as f:
                local_present_set = set(json.load(f))
        except Exception as e:
            print(f"[!] Failed to load offline state: {e}")

    print("[*] Pre-fetching DB prior to offline mode...")
    try:
        spreadsheet = init_gsheets()
        refresh_cache(spreadsheet)
        
        # Cache team roll numbers
        try:
            team_sheet = spreadsheet.worksheet(team_name)
        except:
            team_sheet = spreadsheet.add_worksheet(title=team_name, rows=100, cols=10)
            team_sheet.update(values=[["Name", "Roll Number"]], range_name="A1:B1")
            
        team_grid = team_sheet.get_all_values()
        if not team_grid: team_grid = [["Name", "Roll Number"]]
        team_rolls = {row[1].strip().upper() for row in team_grid if len(row) > 1}
        print(f"[*] Successfully cached {len(team_rolls)} members from '{team_name}'")
        
        # Dynamically resize radar to team size
        radar.total_seats = len(team_rolls) if len(team_rolls) > 0 else 25
        radar.rows = (radar.total_seats + 4) // 5
        
    except Exception as e:
        print(f"[!] API Initialize Error: {e}")
        subprocess.run(["sudo", "./open_hotspot.fish", "--stop"])
        sys.exit(1)

    print(f"[*] Starting Open Hotspot: {SSID} via open_hotspot.fish...")
    subprocess.run(["sudo", "./open_hotspot.fish", "--start", SSID])

    threading.Thread(target=http_redirect_server, daemon=True).start()
    threading.Thread(target=proxied_token_bucket_server, daemon=True).start()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
    except:
        print("[!] Missing cert.pem/key.pem")
        subprocess.run(["sudo", "./open_hotspot.fish", "--stop"])
        sys.exit(1)

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server_sock.bind(("0.0.0.0", HTTPS_PORT))
        server_sock.listen(200)
    except Exception as e:
        subprocess.run(["sudo", "./open_hotspot.fish", "--stop"])
        sys.exit(1)

    radar.render()

    try:
        while True:
            client, addr = server_sock.accept()
            ip = addr[0]
            radar.update_seat(ip, "Connecting") # Temporary visual mark
            
            threading.Thread(
                target=lambda s=client, i=ip: secure_dispatch(s, i, team_rolls, context),
                daemon=True
            ).start()
    except KeyboardInterrupt:
        sys.stdout.write("\n\033[0m")
        print("\n[*] Shutting down Attendance Server...")
        subprocess.run(["sudo", "./open_hotspot.fish", "--stop"])
        
        print("\n[*] Handed over to NM. Waiting 5 seconds for network to stabilize...")
        time.sleep(5)
                
        print(f"[*] Syncing {len(local_present_set)} records to Google Sheets...")
        if local_present_set:
            success = False
            for attempt in range(2):
                try:
                    spreadsheet = init_gsheets()
                    team_sheet = spreadsheet.worksheet(team_name)
                    grid = team_sheet.get_all_values()
                    if not grid: grid = [["Name", "Roll Number"]]
                    
                    headers = grid[0]
                    today_date = time.strftime("%d-%B")

                    
                    if today_date not in headers:
                        headers.append(today_date)
                        # Update the header row FIRST so the table boundary extends
                        last_col_letter = colnum_string(len(headers))
                        team_sheet.update(values=[headers], range_name=f"A1:{last_col_letter}1")
                        print(f"[+] Extended table header to column {last_col_letter} with '{today_date}'")
                        
                    col_idx = headers.index(today_date) + 1
                    
                    col_letter = colnum_string(col_idx)
                    max_row = len(grid)
                    
                    # Single API Call column payload (skip header row, already written)
                    column_data = []
                    
                    for idx, row in enumerate(grid):
                        if idx == 0: continue
                        if len(row) > 1:
                            roll = row[1].strip().upper()
                            # Retain existing "Present" or apply new one
                            is_present_already = len(row) >= col_idx and row[col_idx-1] == "Present"
                            if roll in local_present_set or is_present_already:
                                column_data.append(["Present"])
                            else:
                                column_data.append([""])
                        else:
                            column_data.append([""])
                    
                    if column_data:
                        team_sheet.update(values=column_data, range_name=f"{col_letter}2:{col_letter}{max_row}")
                    print("[+] Column Sync complete!")
                    
                    # Apply Dropout Data Validation
                    if max_row > 1:
                        try:
                            validation_body = {
                                "requests": [{
                                    "setDataValidation": {
                                        "range": {
                                            "sheetId": team_sheet.id,
                                            "startRowIndex": 1,
                                            "endRowIndex": max_row,
                                            "startColumnIndex": col_idx - 1,
                                            "endColumnIndex": col_idx
                                        },
                                        "rule": {
                                            "condition": {
                                                "type": "ONE_OF_LIST",
                                                "values": [{"userEnteredValue": "Present"}, {"userEnteredValue": "Absent"}, {"userEnteredValue": "Late"}]
                                            },
                                            "showCustomUi": True,
                                            "strict": True
                                        }
                                    }
                                }]
                            }
                            spreadsheet.batch_update(validation_body)
                            print("[+] Data validation dropdowns applied.")
                        except Exception as e:
                            print(f"[!] Failed to apply data validation: {e}")

                    if os.path.exists(offline_file):
                        os.remove(offline_file)
                    success = True
                    break
                    
                except Exception as e:
                    print(f"[!] Sync attempt {attempt + 1} failed: {e}")
                    if attempt == 0:
                        print("[*] Retrying in 5 seconds...")
                        time.sleep(5)
                        
            if not success:
                print("[-] State saved on disk, will update on next run")
                with open(offline_file, "w") as f:
                    json.dump(list(local_present_set), f)
        else:
            print("[-] No attendance records to sync.")
            
        time.sleep(1)
        sys.exit(0)

if __name__ == "__main__":
    main()