# NetPulse

Self-hosted LAN observability, Juniper Mist-style Service Level Expectations (SLEs), ntopng L7 Application Health + Hourglass Sankey, and ThousandEyes-style continuous ECMP Path Monitoring — in a single lightweight Python + SQLite Docker container.

## Features

- **Core (Zero extra dependencies — works out of the box):**
  - L2 ARP discovery (`arp-scan`) + ICMP latency/loss probing + 7-day rolling per-hour/weekday baselines
  - Service Level Expectations (**Connectivity**, **Stability**, **Latency**) with 7-day sparklines
  - Device health scoring, anomaly detection, per-device history charts, alert exceptions/muting, and weekly digest
  - **Path Monitor & Interactive Trace:** Continuous scheduled ECMP multi-path probing (`mtr` + rDNS + Team Cymru ASN), latency/loss timeline, route-change detection, and hop-by-hop visual path graphs
- **Optional Integrations (enable only what you have — UI adapts automatically):**
  - **ntopng (REST v2):** Unlocks the **App Health** tab — L7 nDPI top apps (since start / 1h / 24h / 7d / 30d), color-matched **Top Talkers Hourglass Sankey**, TCP retransmission/loss tracking, active security/VPN/blacklist findings, and live flows with 1-click path trace
  - **OPNsense (Kea DHCPv4):** Enriches devices with DHCP reservations and hostnames (supports HA failover URL lists)
  - **Home Assistant (TP-Link Deco):** Adds Wi-Fi band/node roaming analytics, mesh backhaul health, and **Wi-Fi / Mesh** SLE cards
  - **Pluggable Notifiers:** Home Assistant mobile push, ntfy, Discord, Slack, Pushover, or generic JSON webhook
- **Themes & Personal Overlays:**
  - Two built-in dark themes: **Slate** (clean NOC dark theme, default) and **LCARS** (Star Trek translucent dark glass on OLED black) — live-switchable from `Tools ▾`
  - Mount `./config/config.yaml`, optional `./config/custom.css`, and optional `./config/plugins/*.py` to keep your personal homelab setup cleanly separated from the core repo

## Quick Start

```bash
cp .env.example .env
cp config.example.yaml config/config.yaml
cp compose.example.yml compose.yaml

# Edit .env (optional integrations) and config/config.yaml (subnets, known hops, theme)
docker compose up -d --build
```

Open `http://<host-ip>:8780`.

## Personal Overlay Structure (Never Committed)

```text
config/
  config.yaml      # Your site name, theme, LAN subnets, known hops, MAC/OUI overrides, notifiers
  custom.css       # Optional CSS overrides auto-loaded at /custom.css
  plugins/         # Optional Python modules exposing register(ctx) for custom endpoints/collectors
data/
  inventory.db     # SQLite database (history, baselines, alerts, path monitor runs)
```

### Writing a Personal Plugin (`config/plugins/my_plugin.py`)

```python
def register(ctx):
    # ctx provides: db, lock, config, devices_view, register_get, register_post
    ctx["register_get"]("/api/custom/ping", lambda path: {"ok": True})
```

## License

MIT
