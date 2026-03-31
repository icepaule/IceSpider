#!/bin/bash
# Generate self-signed TLS certificate for IceSpider
set -e

CERT_DIR="$(cd "$(dirname "$0")/../certs" && pwd)"
mkdir -p "$CERT_DIR"

if [ -f "$CERT_DIR/icespider.crt" ] && [ -f "$CERT_DIR/icespider.key" ]; then
    echo "Certificates already exist in $CERT_DIR"
    echo "Delete them first if you want to regenerate."
    exit 0
fi

echo "Generating self-signed TLS certificate..."
openssl req -x509 -nodes -days 3650 \
    -newkey rsa:2048 \
    -keyout "$CERT_DIR/icespider.key" \
    -out "$CERT_DIR/icespider.crt" \
    -subj "/C=DE/ST=Security/L=OSINT/O=IceSpider/CN=icespider.local" \
    -addext "subjectAltName=DNS:localhost,DNS:icespider.local,IP:127.0.0.1"

chmod 600 "$CERT_DIR/icespider.key"
chmod 644 "$CERT_DIR/icespider.crt"

echo "Certificates generated in $CERT_DIR"
echo "  - icespider.crt (certificate)"
echo "  - icespider.key (private key)"
