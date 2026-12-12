# SOCbox

**A local-first defensive security toolkit.** SOCbox combines four focused utilities in one responsive glassmorphism workbench: a tabbed Caesar/hash lab, an HTTP security headers & TLS certificate checker, a heuristic phishing URL scanner, and a constrained TCP port scanner.

## Requirements

- Python 3.9 or newer
- No third-party Python packages (standard library only)

## Run locally

```bash
git clone <your-repository-url>
cd socbox
python3 server.py
```

Open <http://127.0.0.1:8000>. The server binds to loopback by default. Stop it with `Ctrl+C`. To select another local port, run `python3 server.py --port 8080`.

`main.py` contains reusable functions; `server.py` serves `index.html` and a small JSON API. The web page and API use relative paths and do not require a build step. `requirements.txt` is intentionally empty of third-party packages.

## Tools and boundaries

- **Caesar cipher:** encode or decode ASCII letters with a configurable shift; other characters are unchanged. It is educational, not secure encryption.
- **Hash generator:** MD5, SHA-256, SHA-384, SHA-512, SHA3-256, and BLAKE2b digests over UTF-8 text. Hashing is not encryption; these general-purpose hashes are not password-storage functions.
- **HTTP security headers & TLS checker:** audits public HTTP/HTTPS endpoints for defensive response headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), flags `Server` / `X-Powered-By` banners, and inspects TLS protocol version, cipher suite, and certificate validity/expiration. Loopback, private, link-local, and reserved IPs are blocked to prevent SSRF.
- **Phishing scanner:** evaluates URL structure locally (for example, HTTP, punycode, embedded credentials, or suspicious hostname wording). It does not open the link, contact its host, or consult reputation feeds. Results are heuristics, not a safety verdict.
- **Recon port scanner:** makes TCP connection attempts to one literal loopback, RFC1918, IPv6 unique-local, or link-local IP address. `localhost` is allowed. Arbitrary DNS names, public IP addresses, CIDR ranges, multicast/reserved addresses, and scans exceeding 128 ports are rejected. A timeout is capped at 1.5 seconds per connection, with bounded concurrency.

Only scan systems and networks you own or have explicit permission to assess. A port result is not a vulnerability assessment; firewalls and routing may affect visibility.

## API quick reference

All API endpoints accept and return JSON:

- `POST /api/caesar` — `{"text":"Hello","shift":3,"action":"encode"}`
- `POST /api/caesar-bruteforce` — `{"text":"Khoor"}`
- `POST /api/hash` — `{"text":"Hello","algorithm":"sha256"}`
- `POST /api/headers` — `{"url":"https://example.com"}`
- `POST /api/phishing` — `{"url":"https://example.com"}`
- `POST /api/ports` — `{"target":"127.0.0.1","ports":"22,80,443","timeout":0.5}`
- `GET /health` — basic readiness response

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Repository layout

```text
index.html                    Single-page UI, styles, animated matrix background, browser logic
assets/fonts/                 Self-hosted Space Grotesk and JetBrains Mono (SIL OFL 1.1)
main.py                       Core utility functions
server.py                     Local standard-library HTTP/API server
manus-routes.json             Page route manifest
requirements.txt              Third-party dependency declaration (none)
SECURITY.md                   Responsible-use and vulnerability reporting policy
.github/workflows/tests.yml   Automated Python checks
tests/test_main.py            Unit tests
```

## License

MIT; see [LICENSE](LICENSE).
