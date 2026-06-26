#!/bin/bash

# Configuration
DOMAIN="attendance.portal"
CA_NAME="AttendanceSystem_Root_CA"

echo "[*] Generating Private Root CA..."
# 1. Create Root Key
openssl genrsa -out ca.key 4096
# 2. Create Root Certificate (Self-signed)
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -out ca.crt -subj "/CN=$CA_NAME"

echo "[*] Generating Domain Certificate for $DOMAIN..."
# 3. Create Domain Key
openssl genrsa -out key.pem 2048
# 4. Create CSR (Certificate Signing Request)
openssl req -new -key key.pem -out domain.csr -subj "/CN=$DOMAIN"

# 5. Create Extension file for SAN (Subject Alternative Name) - CRITICAL for Chrome
echo "authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
subjectAltName = @alt_names

[alt_names]
DNS.1 = $DOMAIN
IP.1 = 192.168.12.1" > domain.ext

# 6. Sign the Domain Certificate with the Root CA
openssl x509 -req -in domain.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
-out cert.pem -days 825 -sha256 -extfile domain.ext

echo "[+] Done!"
echo "[!] IMPORTANT: You must install 'ca.crt' on your phone as a Trusted Root CA."
echo "[!] Files generated: ca.crt, cert.pem, key.pem"
