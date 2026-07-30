# Prism

The program sweeps your subnet, probes each host for common open ports, and renders the results as a radial diagram in the browser.

## Features

- Auto-detects your local IP, subnet, and default gateway
- Concurrent host + port sweep (TCP connect scan) across common service ports (SSH, HTTP/S, SMB, RDP, DNS, databases, etc.)
- Live-updating radial graph with animated beams from your machine to discovered hosts
- Click a host to highlight its connection path
- Simple JSON API (`/start`, `/clear`, `/data`) backing a single-page frontend

## Requirements

- Python 3.9+
- Flask

```bash
pip install flask
```

## Usage

```bash
python app.py
```

Then open `http://localhost:8080` in your browser.

- **Start Sweep** — discovers your subnet and begins scanning
- **Stop/Clear Results** — cancels an in-progress scan or clears results

Large subnets are automatically capped to a /24 (254 hosts) to keep scan times reasonable.

## How it works

- `app.py` — Flask backend. Detects network config via `ip`/`ipconfig`, then uses a thread pool to TCP-connect-scan each host across a fixed port list.
- `index.html` — single-page frontend that polls `/data` and renders results as an SVG "prism" diagram.

## Disclaimer

This tool performs active network scanning. Only run it against networks and devices you own or have explicit permission to scan. Unauthorized scanning may violate local laws or acceptable use policies.
