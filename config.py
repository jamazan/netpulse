#!/usr/bin/env python3
"""config.py - Unified configuration loader for NetPulse.

Loads optional personal overlay from /config/config.yaml (or CONFIG_FILE env var)
and merges with environment variables and sensible generic defaults, keeping the
public codebase free of personal IPs, MACs, or secrets.
"""
import ipaddress
import json
import os
import re
import subprocess

try:
    import yaml
except ImportError:
    yaml = None

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_DIR = os.environ.get("CONFIG_DIR", "/config")
SCAN_IFACE = os.environ.get("SCAN_IFACE", "eth0")


def _find_config_file():
    explicit = os.environ.get("CONFIG_FILE", "").strip()
    if explicit and os.path.isfile(explicit):
        return explicit
    for base in (CONFIG_DIR, os.path.join(HERE, "config")):
        for name in ("config.yaml", "config.yml", "config.json"):
            p = os.path.join(base, name)
            if os.path.isfile(p):
                return p
    return None


def _load_raw():
    p = _find_config_file()
    if not p:
        return {}, None
    try:
        with open(p, "r", encoding="utf-8") as f:
            txt = f.read()
        if p.endswith(".json"):
            data = json.loads(txt) or {}
        elif yaml is not None:
            data = yaml.safe_load(txt) or {}
        else:
            data = json.loads(txt) or {}
        if not isinstance(data, dict):
            return {}, p
        return data, p
    except Exception as e:
        print(f"[config] failed to load {p}: {e}", flush=True)
        return {}, p


def _detect_iface_net(iface):
    """Best-effort detect (ip_str, cidr_str) on SCAN_IFACE via `ip -4 -o addr`."""
    try:
        out = subprocess.check_output(
            ["ip", "-4", "-o", "addr", "show", "dev", iface],
            text=True, stderr=subprocess.DEVNULL, timeout=3,
        )
        m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", out)
        if m:
            ip_s, pfx = m.group(1), int(m.group(2))
            net = ipaddress.ip_network(f"{ip_s}/{pfx}", strict=False)
            return ip_s, str(net)
    except Exception:
        pass
    return "", ""


RAW, CONFIG_PATH = _load_raw()
_DETECTED_IP, _DETECTED_CIDR = _detect_iface_net(SCAN_IFACE)


def _str(cfg_key, env_key, default=""):
    v = os.environ.get(env_key)
    if v is not None and v.strip() != "":
        return v.strip()
    cv = RAW.get(cfg_key)
    if cv is not None and str(cv).strip() != "":
        return str(cv).strip()
    return default


def _list(cfg_key, env_key):
    out = []
    cv = RAW.get(cfg_key)
    if isinstance(cv, list):
        out.extend(str(x).strip() for x in cv if str(x).strip())
    elif isinstance(cv, str) and cv.strip():
        out.extend(x.strip() for x in cv.split(",") if x.strip())
    ev = os.environ.get(env_key, "")
    if ev.strip():
        out.extend(x.strip() for x in ev.split(",") if x.strip())
    return out


# ---- Identity & UI ----
APP_NAME = _str("app_name", "APP_NAME", "NetPulse")
SITE_NAME = _str("site_name", "SITE_NAME", "Home LAN")
THEME = _str("theme", "THEME", "slate").lower()
if THEME not in ("lcars", "slate"):
    THEME = "slate"
AGENT_IP = _str("agent_ip", "AGENT_IP", _DETECTED_IP or "127.0.0.1")

# ---- Network topology ----
_raw_subnets = _list("lan_subnets", "LAN_SUBNETS")
if not _raw_subnets and _DETECTED_CIDR:
    _raw_subnets = [_DETECTED_CIDR]

LAN_SUBNETS = []
for _c in _raw_subnets:
    try:
        LAN_SUBNETS.append(ipaddress.ip_network(_c, strict=False))
    except ValueError:
        print(f"[config] ignoring invalid CIDR in lan_subnets: {_c}", flush=True)


def is_lan_ip(ip_str):
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if LAN_SUBNETS:
        return any(addr in net for net in LAN_SUBNETS)
    return addr.is_private


INFRA_IPS = set(_list("infra_ips", "NTOP_INFRA_IPS"))

# Known hops for Path Trace: { "10.0.0.1": ("Firewall", "LAN / Gateway") }
KNOWN_HOPS = {}
_kh = RAW.get("known_hops")
if isinstance(_kh, dict):
    for hip, val in _kh.items():
        if isinstance(val, dict):
            KNOWN_HOPS[str(hip).strip()] = (str(val.get("label", hip)), str(val.get("role", "LAN / Edge")))
        elif isinstance(val, (list, tuple)) and len(val) >= 2:
            KNOWN_HOPS[str(hip).strip()] = (str(val[0]), str(val[1]))
        elif isinstance(val, str):
            KNOWN_HOPS[str(hip).strip()] = (val, "LAN / Edge")

# ---- Device overrides ----
NO_PING_MACS = {m.lower() for m in _list("no_ping_macs", "NO_PING_MACS")}
MOBILE_MACS = {m.lower() for m in _list("mobile_macs", "MOBILE_MACS")}

# Generic IEEE-private / newer OUIs + user overrides
OUI_VENDORS = {
    "60:74:f4": "Govee",
    "bc:24:11": "Proxmox Server Solutions GmbH",
}
if isinstance(RAW.get("oui_vendors"), dict):
    for k, v in RAW["oui_vendors"].items():
        OUI_VENDORS[str(k).strip().lower()] = str(v).strip()

MAC_VENDORS = {}
if isinstance(RAW.get("mac_vendors"), dict):
    for k, v in RAW["mac_vendors"].items():
        MAC_VENDORS[str(k).strip().lower()] = str(v).strip()

# ---- Path Monitor default targets ----
_DEFAULT_PT = [
    ("Cloudflare DNS", "1.1.1.1", 443),
    ("Google DNS", "8.8.8.8", 443),
    ("Zoom", "zoom.us", 443),
    ("Webex", "webex.com", 443),
    ("Microsoft 365", "outlook.office365.com", 443),
]
PATHMON_DEFAULT_TARGETS = []
if isinstance(RAW.get("path_targets"), list) and RAW["path_targets"]:
    for item in RAW["path_targets"]:
        if isinstance(item, dict) and item.get("target"):
            PATHMON_DEFAULT_TARGETS.append((
                str(item.get("name") or item["target"]),
                str(item["target"]),
                int(item.get("port", 443)),
            ))
if not PATHMON_DEFAULT_TARGETS:
    PATHMON_DEFAULT_TARGETS = _DEFAULT_PT

# ---- Optional personal overlay paths ----
CUSTOM_CSS_PATH = os.path.join(CONFIG_DIR, "custom.css")
if not os.path.isfile(CUSTOM_CSS_PATH):
    alt = os.path.join(HERE, "config", "custom.css")
    if os.path.isfile(alt):
        CUSTOM_CSS_PATH = alt

PLUGINS_DIR = os.path.join(CONFIG_DIR, "plugins")
if not os.path.isdir(PLUGINS_DIR):
    alt_p = os.path.join(HERE, "config", "plugins")
    if os.path.isdir(alt_p):
        PLUGINS_DIR = alt_p

CUSTOM_LINKS = []
if isinstance(RAW.get("custom_links"), list):
    for item in RAW["custom_links"]:
        if isinstance(item, dict) and item.get("label") and item.get("url"):
            CUSTOM_LINKS.append({"label": str(item["label"]), "url": str(item["url"])})

NOTIFIERS_CFG = RAW.get("notifiers") if isinstance(RAW.get("notifiers"), list) else []


def read_custom_css():
    if os.path.isfile(CUSTOM_CSS_PATH):
        try:
            with open(CUSTOM_CSS_PATH, "rb") as f:
                return f.read()
        except Exception:
            pass
    return b""


def public_config(features):
    """Safe frontend config payload (never exposes secrets, tokens, or personal MACs)."""
    return {
        "app_name": APP_NAME,
        "site_name": SITE_NAME,
        "theme": THEME,
        "agent_ip": AGENT_IP,
        "features": features,
        "custom_links": CUSTOM_LINKS,
        "has_custom_css": os.path.isfile(CUSTOM_CSS_PATH),
    }
