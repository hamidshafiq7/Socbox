"""Local HTTP server for SOCbox; defaults to loopback and uses no dependencies."""
from __future__ import annotations

import argparse
import json
import math
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import main as core

ROOT = Path(__file__).resolve().parent
MAX_REQUEST_BYTES = 256 * 1024


class SOCboxHandler(BaseHTTPRequestHandler):
    server_version = "SOCbox"
    sys_version = ""

    def _headers(self, content_type: str, length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'")

    def _send_bytes(self, status: int, payload: bytes, content_type: str) -> None:
        self.send_response(status)
        self._headers(content_type, len(payload))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def _send_json(self, status: int, value: dict) -> None:
        payload = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, payload, "application/json; charset=utf-8")

    def _read_json(self) -> dict:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            raise ValueError("Request body is required.")
        try:
            length = int(length_header)
        except ValueError as exc:
            raise ValueError("Invalid request length.") from exc
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("Request body is too large.")
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Request body must be valid UTF-8 JSON.") from exc
        if not isinstance(data, dict):
            raise ValueError("Request body must be a JSON object.")
        return data

    @staticmethod
    def _text(data: dict, key: str, max_length: int) -> str:
        value = data.get(key)
        if not isinstance(value, str):
            raise ValueError(f"{key} must be text.")
        if len(value) > max_length:
            raise ValueError(f"{key} is too long (maximum {max_length} characters).")
        return value

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path).path
        if path in {"/", "/index.html"}:
            self._send_bytes(200, (ROOT / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif path == "/health":
            self._send_json(200, {"ok": True, "app": "SOCbox"})
        elif path == "/manus-routes.json":
            self._send_bytes(200, (ROOT / "manus-routes.json").read_bytes(), "application/json; charset=utf-8")
        elif path.startswith("/assets/"):
            target = (ROOT / urllib.parse.unquote(path).lstrip("/")).resolve()
            mime = {".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8"}.get(target.suffix)
            if mime and target.is_file() and (ROOT / "assets") in target.parents:
                self._send_bytes(200, target.read_bytes(), mime)
            else:
                self._send_json(404, {"error": "Not found."})
        elif path == "/favicon.ico":
            self._send_bytes(204, b"", "image/x-icon")
        else:
            self._send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path).path
        if path not in {"/api/caesar", "/api/caesar-bruteforce", "/api/hash", "/api/headers", "/api/phishing", "/api/ports"}:
            self._send_json(404, {"error": "Not found."})
            return
        try:
            data = self._read_json()
            if path == "/api/caesar":
                text = self._text(data, "text", 100_000)
                shift = data.get("shift", 0)
                if isinstance(shift, bool) or not isinstance(shift, int):
                    raise ValueError("Shift must be an integer.")
                if abs(shift) > 1_000_000:
                    raise ValueError("Shift must be between -1,000,000 and 1,000,000.")
                action = data.get("action", "encode")
                if action not in {"encode", "decode"}:
                    raise ValueError("Action must be encode or decode.")
                result = core.caesar_cipher(text, shift if action == "encode" else -shift)
                self._send_json(200, {"result": result})
            elif path == "/api/caesar-bruteforce":
                text = self._text(data, "text", 100_000)
                self._send_json(200, {"results": core.caesar_bruteforce(text)})
            elif path == "/api/hash":
                text = self._text(data, "text", 100_000)
                algorithm = data.get("algorithm", "sha256")
                if not isinstance(algorithm, str):
                    raise ValueError("Algorithm must be a string.")
                self._send_json(200, {"algorithm": algorithm, "digest": core.hash_text(text, algorithm)})
            elif path == "/api/headers":
                url = self._text(data, "url", 2048)
                self._send_json(200, core.inspect_security_headers(url))
            elif path == "/api/phishing":
                url = self._text(data, "url", 4096)
                self._send_json(200, core.scan_phishing_url(url))
            else:
                target = self._text(data, "target", 128)
                ports = data.get("ports", "22,80,443")
                timeout = data.get("timeout", 0.5)
                if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout):
                    raise ValueError("Timeout must be a finite number of seconds.")
                self._send_json(200, core.scan_ports(target, ports, timeout))
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception:
            self.log_error("Unhandled request error for %s", path)
            self._send_json(500, {"error": "The request could not be completed."})

    def log_message(self, format: str, *args: object) -> None:
        super().log_message(format, *args)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local SOCbox web toolkit.")
    parser.add_argument("--host", default=os.environ.get("SOCBOX_HOST", "127.0.0.1"), help="Bind address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")), help="HTTP port (default: 8000).")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")

    server = ThreadingHTTPServer((args.host, args.port), SOCboxHandler)
    server.daemon_threads = True
    print(f"SOCbox listening at http://{args.host}:{args.port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping SOCbox.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
