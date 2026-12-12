# Security Policy

## Responsible use
SOCbox is a defensive toolkit. Scan only systems and networks you own or have explicit written permission to assess. The port scanner is restricted to one localhost, private, or link-local IP and at most 128 ports.

## Reporting a vulnerability
Open a private security advisory on GitHub (Security tab, "Report a vulnerability"). Do not open a public issue for undisclosed vulnerabilities. Include affected files, reproduction steps, and impact.

## Scope notes
- The server binds to 127.0.0.1 by default. Exposing it to a network is unsupported.
- The HTTP security headers and TLS checker blocks loopback, private, link-local, and reserved IP targets (including across redirects) to prevent Server-Side Request Forgery (SSRF).
- The phishing scanner is heuristic and not a reputation service.
