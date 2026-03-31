#!/usr/bin/env python3
"""
IceSpider Health Check - Verify all services are running correctly.

Usage:
    python healthcheck.py
    docker-compose exec spiderfoot python /home/spiderfoot/scripts/healthcheck.py
"""

import json
import os
import sys

try:
    import requests
except ImportError:
    print("FAIL: 'requests' package not available")
    sys.exit(1)


def check_spiderfoot(url="http://localhost:5001"):
    """Check SpiderFoot web UI is responding."""
    try:
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            return True, f"SpiderFoot OK (HTTP {resp.status_code})"
        return False, f"SpiderFoot returned HTTP {resp.status_code}"
    except Exception as e:
        return False, f"SpiderFoot unreachable: {e}"


def check_ollama(host=None):
    """Check Ollama is responding and has models available."""
    host = host or os.environ.get("OLLAMA_HOST", "http://10.10.0.210:11434")
    try:
        resp = requests.get(f"{host}/api/tags", timeout=10)
        models = resp.json().get('models', [])
        model_names = [m['name'] for m in models]
        if models:
            return True, f"Ollama OK ({len(models)} models: {', '.join(model_names[:5])})"
        return False, "Ollama running but no models available. Pull a model: ollama pull llama3:8b"
    except Exception as e:
        return False, f"Ollama unreachable at {host}: {e}"


def check_tor(host="localhost", port=9050):
    """Check Tor SOCKS proxy is available."""
    try:
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        result = sock.connect_ex((host, port))
        sock.close()
        if result == 0:
            return True, f"Tor proxy OK (SOCKS5 on {host}:{port})"
        return False, f"Tor proxy not listening on {host}:{port}"
    except Exception as e:
        return False, f"Tor proxy check failed: {e}"


def check_modules():
    """Check custom IceSpider modules are loaded."""
    try:
        resp = requests.get("http://localhost:5001/modules", timeout=10)
        modules = resp.json()
        ice_modules = [m for m in modules if 'ollama' in m.lower() or 'abuseipdb' in m.lower() or 'cve_enrich' in m.lower()]
        if ice_modules:
            return True, f"Custom modules loaded: {', '.join(ice_modules)}"
        return False, "No custom IceSpider modules detected"
    except Exception as e:
        return False, f"Could not check modules: {e}"


def check_database():
    """Check SpiderFoot database is accessible."""
    db_path = os.environ.get("SPIDERFOOT_DB", "/var/lib/spiderfoot/spiderfoot.db")
    try:
        import sqlite3
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM tbl_scan_instance")
        count = cursor.fetchone()[0]
        conn.close()
        return True, f"Database OK ({count} scans recorded)"
    except Exception as e:
        return False, f"Database error: {e}"


def main():
    print("=" * 50)
    print("IceSpider Health Check")
    print("=" * 50)

    checks = [
        ("SpiderFoot", check_spiderfoot),
        ("Ollama LLM", check_ollama),
        ("Tor Proxy", check_tor),
        ("Custom Modules", check_modules),
        ("Database", check_database),
    ]

    all_ok = True
    for name, check_fn in checks:
        ok, msg = check_fn()
        status = "OK" if ok else "FAIL"
        icon = "[+]" if ok else "[-]"
        print(f"  {icon} {name}: {msg}")
        if not ok:
            all_ok = False

    print("=" * 50)
    if all_ok:
        print("All checks passed.")
    else:
        print("Some checks failed. Review the output above.")
        sys.exit(1)


if __name__ == "__main__":
    main()
