# Windscribe Smart Scanner & Site Compatibility Dashboard

![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=flat-square)
![Built With](https://img.shields.io/badge/Built%20With-PowerShell%20%2B%20HTML%2FJS-5391FE?style=flat-square)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-22C55E?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square)

A lightweight, zero-dependency local web dashboard for Windows built with PowerShell (`HttpListener`) and vanilla HTML/JS. It automates protocol and port discovery via the official `windscribe-cli` and verifies real internet connectivity alongside live geo-restriction checks for target services.

![Dashboard Screenshot](./screenshot.png)

## Features

- **Smart 2-Stage Scanning:** Probes 1-2 locations first to discover a working protocol and port, then sweeps remaining cities using only the winning configuration to eliminate wasted retries.
- **Live Site Compatibility Checks:** Tests exit IPs in real time against geo-restricted and Cloudflare-protected services (`Polymarket`, `BC.Game`, `Claude`, `Gemini`, plus optional custom domains).
- **Auto-Stop Rules:** Automatically halts scanning and stays connected as soon as an exit IP satisfies your criteria (first working VPN, a specific target site, or all selected sites).
- **Saved Winners History:** Persists working server/protocol pairs locally (`winners.json`) for one-click re-testing in future sessions.
- **Zero External Dependencies:** Runs natively on Windows PowerShell with no Node.js, Python, or third-party runtimes required.

## Project Structure

- `dashboard.ps1` - Local HTTP server (`http://localhost:8787`), REST API endpoints, and background runspace scan runner.
- `helpers.ps1` - Process wrapper around `windscribe-cli.exe`, IP geolocation probe, HTTP/Cloudflare site checkers, and local JSON persistence.
- `index.html` - Responsive single-file dashboard with live polling, site filters, and one-click connect/disconnect actions.
- `start.bat` - Relative-path launcher for Windows.

## Requirements

- Windows 10 / 11
- Windscribe Desktop App installed (`C:\Program Files\Windscribe\windscribe-cli.exe`)
- Active logged-in Windscribe session running in the background

## Quick Start

1. Clone the repository:
```bash
git clone https://github.com/DieHardpepe/windscribe-smart-dashboard.git
cd windscribe-smart-dashboard
```
2. Make sure the Windscribe desktop app is open and logged in.
3. Double-click `start.bat` (or run `.\dashboard.ps1` from PowerShell).
4. The dashboard opens automatically at `http://localhost:8787/`.

## Security & Privacy

- No account credentials or API keys are read or stored; all VPN commands delegate directly to the official local `windscribe-cli`.
- Personal scan history is stored locally in `winners.json` and excluded from version control via `.gitignore`.

## Author

- **GitHub:** [DieHardpepe](https://github.com/DieHardpepe)
- **X (Twitter):** [@diehard_pepe](https://x.com/diehard_pepe)
- **Telegram:** [@diehardpepe](https://t.me/diehardpepe)

## Disclaimer

This is an independent open-source utility and is not affiliated with or endorsed by Windscribe.
