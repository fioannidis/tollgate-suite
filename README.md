# Tollgate Suite

A zero-dependency, standard-library Python intercepting web proxy and HTTP testing toolkit with a browser-based workbench.

![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![Tests](https://img.shields.io/badge/tests-29%20unit%20tests-brightgreen)

---

## Overview & Key Features

Tollgate is a clean-room intercepting web proxy built with Python's standard library (`http.server`, `socket`, `ssl`, `threading`, `difflib`) and a single-page HTML/JS control UI. HTTPS interception uses the `openssl` CLI binary to generate per-host certificates signed by a local CA.

| Module | Capabilities |
| --- | --- |
| **Proxy / Intercept** | Hold in-scope requests and (optionally) responses; edit raw HTTP messages in-place; **Forward**, **Forward all**, or **Drop** (`Alt+F` / `Alt+D`); skip static assets; queue with `REQ`/`RES` badges. Turning intercept off releases the queue. |
| **HTTP History** | Live request/response log with host/path/method/status filtering, tunnel/static toggles, **Raw / Pretty / Render** (sandboxed `iframe`) views, inline flow notes, and JSON project export (`/api/export`). |
| **HTTPS MITM** | Local CA in `~/.tollgate` (`TOLLGATE_HOME`), per-host leaf certs signed on demand (auto-detects `openssl` including Git for Windows), restricted key permissions, or passthrough TCP tunnelling when decryption is disabled. |
| **One-Click Chromium** | **Open Chromium** launches Chrome/Chromium/Edge/Brave with an isolated profile, pre-configured proxy, suppressed background telemetry, and SPKI pinning for Tollgate's CA. |
| **Repeater** | Multi-tab raw request editor with automatic `Content-Length` recalculation, optional **Follow redirects** (`3xx`), and response viewer. |
| **Intruder** | `§` payload markers; **Sniper**, **Battering Ram**, **Pitchfork**, and **Cluster Bomb** attacks; list, numeric range, and file-loaded payload sets; prefix/suffix and URL-encoding; grep-match highlighting; configurable threads, per-request cooldown, stop control, and **CSV export** (capped at 200,000 requests). |
| **Decoder & Comparer** | Chainable transforms (URL, Base64, HTML, Hex, Gunzip, **JWT decode**, MD5/SHA-1/SHA-256/SHA-512) and word/line diffing with similarity scoring. |
| **Target & Settings** | Regex/substring scope rules, hierarchical site map, match-and-replace rules (plain or regex on requests/responses), and right-click context menus across all panels. |

### Not Included

Vulnerability scanner, extension store, out-of-band collaborator, WebSocket interception, HTTP/2, and upstream proxy chaining.

---

## Architecture

```mermaid
flowchart LR
    Browser["Browser / HTTP Client"] -->|HTTP / CONNECT| Proxy["ProxyServer (127.0.0.1:8080)"]
    Proxy -->|HTTP / TLS| Upstream["Target Server"]
    Proxy <-->|Intercept Queue & Flows| State["Shared State + CertAuthority (openssl)"]
    UI["Web Workbench (static/index.html)"] <-->|REST API + X-Tollgate Guard| Api["Api Server (127.0.0.1:8081)"]
    Api <--> State
```

- **Security Guards**: The local control API binds to `127.0.0.1`, rejects foreign `Host` headers to prevent DNS rebinding (override with `TOLLGATE_ALLOW_HOST`), and requires `X-Tollgate: 1` on every `POST` request.

---

## Quick Start / Installation

### Prerequisites

- **Python 3.10+** (standard library only — no third-party Python packages required)
- **`openssl`** CLI binary in `PATH` (required for HTTPS decryption; without it, HTTPS traffic is tunnelled)
- *(Optional)* Chrome, Chromium, Edge, or Brave for the **Open Chromium** button (`TOLLGATE_BROWSER=/path/to/browser` to override)

### Run Tollgate

```bash
git clone https://github.com/fioannidis/tollgate-suite.git
cd tollgate-suite

# Start with defaults (UI: http://127.0.0.1:8081, Proxy: 127.0.0.1:8080)
python suite.py

# Or specify custom ports
python suite.py --proxy-port 9090 --ui-port 9091
```

1. Open `http://127.0.0.1:8081` in your browser.
2. Click **Open Chromium** (top right, with an optional start URL) to launch an isolated browser pre-configured to use the proxy and trust Tollgate's CA.
3. Toggle **Intercept** on in the **Proxy** tab and browse.

> To configure a separate browser manually, set its HTTP/HTTPS proxy to `127.0.0.1:8080` and import the CA certificate from **Settings → Download CA certificate** (or `/api/ca`) into a dedicated profile. CA keys are stored in `~/.tollgate` (override with `TOLLGATE_HOME`).

---

## Running Tests

### Python Unit & Integration Tests

Runs 29 tests covering HTTP proxying, request/response interception, match-and-replace rules, HTTPS MITM, Repeater (including redirect following), Intruder (all 4 attack modes, cooldown, grep, CSV export), Decoder (including JWT), Comparer, flow notes, site map, and API security guards:

```bash
python -m unittest discover -s tests -v
```

> Note: `test_mitm_decrypts_https` requires `openssl` in `PATH` (skipped otherwise), and `test_browser_launch_through_proxy` requires a Chromium-based browser.

### Browser End-to-End Tests (Playwright)

Drives the live web UI in headless Chromium against a local HTTP/HTTPS test target:

```bash
npm install
npx playwright install chromium

# Terminal 1: Start local E2E target (HTTP :18099, HTTPS :18443)
python tests/e2e/target.py

# Terminal 2: Start Tollgate in headless browser mode
TOLLGATE_BROWSER_HEADLESS=1 python suite.py --proxy-port 18080 --ui-port 18081

# Terminal 3: Run E2E suite
node tests/e2e/e2e.js
```

---

## Screenshots

> _Screenshots of the Proxy Intercept, HTTP History, Repeater, and Intruder views will be added here._

---

## Authorized / Educational Use Disclaimer

Tollgate is intended strictly for **authorized security testing, debugging, and educational use** against systems you own or have explicit written permission to test. You are responsible for complying with all applicable laws and regulations.

---

## License

Released under the [MIT License](LICENSE).
