#!/usr/bin/env python3
"""notifiers.py - Pluggable alert notification backends for NetPulse.

Supported backends (via config.yaml `notifiers:` or environment variables):
  - Home Assistant notify service (HA_URL + HA_TOKEN + ALERT_NOTIFY)
  - ntfy (NTFY_URL, optional NTFY_TOKEN)
  - Discord webhook (DISCORD_WEBHOOK_URL)
  - Slack webhook (SLACK_WEBHOOK_URL)
  - Pushover (PUSHOVER_TOKEN + PUSHOVER_USER)
  - Generic JSON webhook (WEBHOOK_URL)
"""
import json
import os
import time
import urllib.parse
import urllib.request
import config

ALERTS_ENABLED = os.environ.get("ALERTS_ENABLED", "true").lower() == "true"

_ha_url = ""
_ha_token = ""


def init(ha_url="", ha_token=""):
    global _ha_url, _ha_token
    _ha_url = (ha_url or "").rstrip("/")
    _ha_token = ha_token or ""


def _build_backends():
    backends = []
    seen = set()

    def add(b):
        key = (b.get("type"), b.get("url") or b.get("service") or b.get("user") or "")
        if key not in seen:
            seen.add(key)
            backends.append(b)

    # 1. Structured entries from config.yaml
    for item in config.NOTIFIERS_CFG:
        if isinstance(item, dict) and item.get("type") and item.get("enabled", True):
            add(dict(item))

    # 2. Environment variables
    ha_svc = os.environ.get("ALERT_NOTIFY", "").strip()
    if ha_svc and _ha_url and _ha_token:
        add({"type": "homeassistant", "service": ha_svc})

    ntfy_url = os.environ.get("NTFY_URL", "").strip()
    if ntfy_url:
        add({"type": "ntfy", "url": ntfy_url, "token": os.environ.get("NTFY_TOKEN", "").strip()})

    discord_url = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    if discord_url:
        add({"type": "discord", "url": discord_url})

    slack_url = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
    if slack_url:
        add({"type": "slack", "url": slack_url})

    po_tok = os.environ.get("PUSHOVER_TOKEN", "").strip()
    po_usr = os.environ.get("PUSHOVER_USER", "").strip()
    if po_tok and po_usr:
        add({"type": "pushover", "token": po_tok, "user": po_usr})

    wh_url = os.environ.get("WEBHOOK_URL", "").strip()
    if wh_url:
        add({"type": "webhook", "url": wh_url})

    return backends


def configured():
    out = []
    for b in _build_backends():
        t = b["type"]
        if t == "homeassistant":
            out.append(f"homeassistant:{b.get('service', '')}")
        else:
            out.append(t)
    return out


def _post_json(url, payload, headers=None):
    hdrs = {"Content-Type": "application/json", "User-Agent": f"{config.APP_NAME}/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST", headers=hdrs)
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.read()


def send(title, message, tag="", level="info"):
    if not ALERTS_ENABLED:
        return False
    backends = _build_backends()
    if not backends:
        return False
    any_ok = False
    for b in backends:
        t = b.get("type", "").lower()
        try:
            if t == "homeassistant":
                svc = b.get("service", "").strip()
                url = (b.get("url") or _ha_url).rstrip("/")
                tok = b.get("token") or _ha_token
                if not (svc and url and tok):
                    continue
                _post_json(
                    f"{url}/api/services/notify/{svc}",
                    {"title": title, "message": message, "data": {"tag": tag, "group": config.APP_NAME.lower()}},
                    {"Authorization": "Bearer " + tok},
                )
                any_ok = True
            elif t == "ntfy":
                hdrs = {"Title": title, "Priority": "4" if level == "critical" else "3", "Tags": tag or "satellite"}
                if b.get("token"):
                    hdrs["Authorization"] = "Bearer " + b["token"]
                req = urllib.request.Request(b["url"], data=message.encode("utf-8"), method="POST", headers=hdrs)
                with urllib.request.urlopen(req, timeout=15):
                    pass
                any_ok = True
            elif t == "discord":
                color = 0xFF7070 if level == "critical" else (0xFFCC66 if level == "warning" else 0x4DA3FF)
                _post_json(b["url"], {"embeds": [{"title": title, "description": message, "color": color}]})
                any_ok = True
            elif t == "slack":
                _post_json(b["url"], {"text": f"*{title}*\n{message}"})
                any_ok = True
            elif t == "pushover":
                data = urllib.parse.urlencode({
                    "token": b["token"],
                    "user": b["user"],
                    "title": title,
                    "message": message,
                    "priority": 1 if level == "critical" else 0,
                }).encode()
                req = urllib.request.Request("https://api.pushover.net/1/messages.json", data=data, method="POST")
                with urllib.request.urlopen(req, timeout=15):
                    pass
                any_ok = True
            elif t == "webhook":
                _post_json(b["url"], {
                    "app": config.APP_NAME,
                    "site": config.SITE_NAME,
                    "title": title,
                    "message": message,
                    "tag": tag,
                    "level": level,
                    "ts": int(time.time()),
                })
                any_ok = True
        except Exception as e:
            print(f"[notify:{t}] failed: {e}", flush=True)
    return any_ok
