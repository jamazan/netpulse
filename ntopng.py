"""ntopng REST v2 poller, per-device application/TCP health, and active findings engine for netinv."""
import concurrent.futures
import ipaddress
import json
import os
import re
import ssl
import threading
import time
import urllib.parse
import urllib.request
import config
import health

NTOPNG_URLS = [u.strip().rstrip("/") for u in os.environ.get("NTOPNG_URL", "").split(",") if u.strip()]
NTOPNG_TOKEN = os.environ.get("NTOPNG_TOKEN", "").strip()
NTOPNG_IFID = os.environ.get("NTOPNG_IFID", "0").strip() or "0"
NTOPNG_INTERVAL = int(os.environ.get("NTOPNG_INTERVAL", "60"))
DEVICE_CACHE_TTL = 30

# Tunable thresholds (overridable via env vars)
TCP_ISSUE_WARN_PCT = float(os.environ.get("NTOP_TCP_WARN_PCT", "2.0"))
TCP_ISSUE_PUSH_PCT = float(os.environ.get("NTOP_TCP_PUSH_PCT", "5.0"))
TCP_MIN_PKTS = int(os.environ.get("NTOP_TCP_MIN_PKTS", "3000"))
TCP_MIN_LOST = int(os.environ.get("NTOP_TCP_MIN_LOST", "30"))
# ntopng 7.0.d20260922 miscounts 0-byte pure ACKs on long-lived push streams as TCP retransmissions;
# alert on actual TCP sequence-gap loss by default unless NTOP_TCP_INCLUDE_RETRANS=true.
TCP_INCLUDE_RETRANS = os.environ.get("NTOP_TCP_INCLUDE_RETRANS", "false").strip().lower() in ("1", "true", "yes")
UNREACH_MIN = int(os.environ.get("NTOP_UNREACH_MIN", "15"))
DNS_ERR_MIN = int(os.environ.get("NTOP_DNS_ERR_MIN", "15"))
HTTP_5XX_MIN = int(os.environ.get("NTOP_HTTP_5XX_MIN", "5"))
BW_UP_MBPS = float(os.environ.get("NTOP_BW_UP_MBPS", "25.0"))
BW_TOT_MBPS = float(os.environ.get("NTOP_BW_TOT_MBPS", "80.0"))
BW_STREAK_POLLS = int(os.environ.get("NTOP_BW_STREAK", "3"))

VPN_APPS = {
    "nordvpn", "wireguard", "openvpn", "protonvpn", "mullvad", "surfshark",
    "expressvpn", "tor", "psiphon", "softether", "hotspotshield", "cyberghost",
    "windscribe", "shadowsocks", "socks", "ipvanish", "privateinternetaccess",
    "torguard", "ultrasurf", "hideme", "tailscale", "zerotier",
}
INFRA_IPS = config.INFRA_IPS
# Noisy ntopng default alerts to exclude from security findings (multicast/IoT baseline noise)
NOISY_ALERTS = (
    "susp. device protocol",
    "suspicious device protocol",
    "broadcast",
    "multicast",
    "unknown protocol",
    "unexpected dhcp",
    "flow risk: ndpi_unidirectional_traffic",
)

_SSL_CTX = ssl._create_unverified_context()
_TAG_RE = re.compile(r"<[^>]+>")

_lock = threading.Lock()
_state = {
    "last_poll": None,
    "error": None,
    "interface": {},
    "tcp_states": [],
    "apps": [],
    "live_apps": [],
    "flows": [],
    "alerts": [],
    "hosts_by_ip": {},
    "hosts_by_mac": {},
    "host_deep": {},     # ip -> parsed deep host dict
    "findings": [],      # list of active findings (unmuted)
    "health": {},
}
_dev_cache = {}          # ip -> (ts, data)
_prev_host = {}          # ip -> (ts, tcp_pkts, retrans, lost, dns_err, http_5xx)
_bw_streak = {}          # ip -> consecutive polls above bandwidth threshold
_rows_fn = None
_db = None
_db_lock = None
_prev_app_totals = {}    # app -> (bytes_total, bytes_sent, bytes_rcvd)
_last_app_snap = 0.0
APP_SNAP_EVERY = 300     # persist L7 app deltas every 5 minutes
APP_RETAIN_DAYS = 31


def init_db(db, db_lock):
    global _db, _db_lock, _prev_app_totals
    _db = db
    _db_lock = db_lock
    with _db_lock:
        _db.executescript("""
            CREATE TABLE IF NOT EXISTS app_deltas(
                ts REAL NOT NULL,
                app TEXT NOT NULL,
                breed TEXT DEFAULT '',
                d_total INTEGER NOT NULL,
                d_sent INTEGER NOT NULL,
                d_rcvd INTEGER NOT NULL,
                flows INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_app_deltas_ts ON app_deltas(ts);
            CREATE TABLE IF NOT EXISTS app_last(
                app TEXT PRIMARY KEY,
                bytes_total INTEGER NOT NULL,
                bytes_sent INTEGER NOT NULL,
                bytes_rcvd INTEGER NOT NULL,
                ts REAL NOT NULL
            );
        """)
        _db.commit()
        rows = _db.execute("SELECT app, bytes_total, bytes_sent, bytes_rcvd FROM app_last").fetchall()
        _prev_app_totals = {r[0]: (int(r[1]), int(r[2]), int(r[3])) for r in rows}


def _record_app_deltas(now, apps):
    global _last_app_snap, _prev_app_totals
    if _db is None or _db_lock is None or not apps:
        return
    if _last_app_snap and (now - _last_app_snap) < APP_SNAP_EVERY:
        return
    _last_app_snap = now

    is_first_ever = (len(_prev_app_totals) == 0)
    ins = []
    new_last = []
    for a in apps:
        name = a["name"]
        bt = int(a["bytes_total"] or 0)
        bs = int(a["bytes_sent"] or 0)
        br = int(a["bytes_rcvd"] or 0)
        fl = int(a["num_flows"] or 0)
        breed = a.get("breed") or ""
        new_last.append((name, bt, bs, br, now))
        prev = _prev_app_totals.get(name)
        if prev is not None:
            # Handle ntopng counter reset gracefully (if cur < prev, treat cur as fresh delta)
            dt = (bt - prev[0]) if bt >= prev[0] else bt
            ds = (bs - prev[1]) if bs >= prev[1] else bs
            dr = (br - prev[2]) if br >= prev[2] else br
            if dt > 0:
                ins.append((now, name, breed, dt, max(0, ds), max(0, dr), fl))
        elif not is_first_ever and bt > 0:
            # Brand-new app seen after baseline initialized
            ins.append((now, name, breed, bt, bs, br, fl))
        _prev_app_totals[name] = (bt, bs, br)

    with _db_lock:
        if ins:
            _db.executemany(
                "INSERT INTO app_deltas(ts, app, breed, d_total, d_sent, d_rcvd, flows) VALUES(?,?,?,?,?,?,?)",
                ins,
            )
        if new_last:
            _db.executemany(
                "INSERT OR REPLACE INTO app_last(app, bytes_total, bytes_sent, bytes_rcvd, ts) VALUES(?,?,?,?,?)",
                new_last,
            )
        _db.execute("DELETE FROM app_deltas WHERE ts < ?", (now - APP_RETAIN_DAYS * 86400,))
        _db.commit()


def _query_app_ranges(now):
    if _db is None or _db_lock is None:
        return {}, 0
    ranges = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
    out = {}
    span = 0
    with _db_lock:
        row0 = _db.execute("SELECT MIN(ts) FROM app_deltas").fetchone()
        if row0 and row0[0]:
            span = max(0, int(now - float(row0[0])))
        else:
            row1 = _db.execute("SELECT MIN(ts) FROM app_last").fetchone()
            if row1 and row1[0]:
                span = max(0, int(now - float(row1[0])))
        for label, secs in ranges.items():
            rows = _db.execute(
                """SELECT app, MAX(breed), SUM(d_total) bt, SUM(d_sent) bs, SUM(d_rcvd) br, MAX(flows) fl
                   FROM app_deltas WHERE ts >= ?
                   GROUP BY app ORDER BY bt DESC LIMIT 25""",
                (now - secs,),
            ).fetchall()
            tot = sum(int(r[2] or 0) for r in rows) or 1
            out[label] = {
                "bytes_total": sum(int(r[2] or 0) for r in rows),
                "apps": [
                    {
                        "name": r[0],
                        "breed": r[1] or "",
                        "bytes_total": int(r[2] or 0),
                        "bytes_sent": int(r[3] or 0),
                        "bytes_rcvd": int(r[4] or 0),
                        "num_flows": int(r[5] or 0),
                        "pct": round(int(r[2] or 0) * 100.0 / tot, 1),
                    }
                    for r in rows
                ],
            }
    return out, span


def enabled():
    return bool(NTOPNG_URLS and NTOPNG_TOKEN)


def _as_int(v):
    if isinstance(v, dict):
        if "total" in v:
            return _as_int(v.get("total"))
        return sum(_as_int(x) for x in v.values())
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _is_local_or_mcast(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return True


def _get(path, timeout=10):
    last_err = None
    for base in NTOPNG_URLS:
        url = f"{base}{path}"
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Token {NTOPNG_TOKEN}",
                "Accept": "application/json",
            },
        )
        try:
            ctx = _SSL_CTX if url.startswith("https://") else None
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                raw = r.read()
                if not raw:
                    raise RuntimeError("empty response")
                d = json.loads(raw)
                if isinstance(d, dict) and d.get("rc", 0) not in (0, None):
                    raise RuntimeError(d.get("rc_str_hr") or d.get("rc_str") or f"rc={d.get('rc')}")
                return d.get("rsp") if isinstance(d, dict) else d
        except Exception as e:
            last_err = e
    raise RuntimeError(f"ntopng unreachable: {last_err}")


def _clean_html(s):
    if not s:
        return ""
    return _TAG_RE.sub("", str(s)).strip()


def _sev_label(sev_val):
    try:
        v = int(sev_val)
    except (TypeError, ValueError):
        v = 0
    if v >= 5:
        return "error"
    if v >= 4:
        return "warning"
    if v >= 3:
        return "notice"
    return "info"


def _compute_tcp_health(retrans, lost, ooo, total_pkts):
    denom = max(int(total_pkts or 0), 1)
    r_pct = round((int(retrans or 0) / denom) * 100.0, 2) if total_pkts else 0.0
    l_pct = round((int(lost or 0) / denom) * 100.0, 2) if total_pkts else 0.0
    bad_pct = round(r_pct + l_pct, 2) if TCP_INCLUDE_RETRANS else l_pct
    status = "ok" if bad_pct < 1.0 else ("warn" if bad_pct < 3.0 else "bad")
    return {
        "packets_total": int(total_pkts or 0),
        "retransmissions": int(retrans or 0),
        "retrans_pct": r_pct,
        "lost": int(lost or 0),
        "loss_pct": l_pct,
        "out_of_order": int(ooo or 0),
        "issue_pct": bad_pct,
        "status": status,
    }


def _parse_host_deep(hd):
    if not isinstance(hd, dict) or not hd:
        return None
    ndpi = hd.get("ndpi") or {}
    apps = []
    tot_b = 0
    for name, st in ndpi.items():
        if not isinstance(st, dict):
            continue
        bs = _as_int(st.get("bytes.sent"))
        br = _as_int(st.get("bytes.rcvd"))
        bt = bs + br
        tot_b += bt
        apps.append({
            "name": name,
            "breed": st.get("breed") or "",
            "bytes_total": bt,
            "bytes_sent": bs,
            "bytes_rcvd": br,
            "num_flows": _as_int(st.get("num_flows")),
            "duration": _as_int(st.get("duration")),
        })
    tot_b = tot_b or 1
    for a in apps:
        a["pct"] = round(a["bytes_total"] * 100.0 / tot_b, 1)
    apps.sort(key=lambda x: x["bytes_total"], reverse=True)

    ts_s = hd.get("tcpPacketStats.sent") or {}
    ts_r = hd.get("tcpPacketStats.rcvd") or {}
    tcp_pkts = _as_int(hd.get("tcp.packets.sent")) + _as_int(hd.get("tcp.packets.rcvd"))
    retrans = _as_int(ts_s.get("retransmissions")) + _as_int(ts_r.get("retransmissions"))
    lost = _as_int(ts_s.get("lost")) + _as_int(ts_r.get("lost"))
    ooo = _as_int(ts_s.get("out_of_order")) + _as_int(ts_r.get("out_of_order"))
    tcp_h = _compute_tcp_health(retrans, lost, ooo, tcp_pkts)
    tcp_h["retrans_sent"] = _as_int(ts_s.get("retransmissions"))
    tcp_h["retrans_rcvd"] = _as_int(ts_r.get("retransmissions"))
    tcp_h["lost_sent"] = _as_int(ts_s.get("lost"))
    tcp_h["lost_rcvd"] = _as_int(ts_r.get("lost"))
    tcp_h["seq_problems"] = bool(hd.get("tcp.packets.seq_problems"))

    dns_d = hd.get("dns") or {}
    dns_sent = dns_d.get("sent") or {}
    dns_rcvd = dns_d.get("rcvd") or {}
    dns_ok = _as_int(dns_sent.get("num_replies_ok")) + _as_int(dns_rcvd.get("num_replies_ok"))
    dns_err = _as_int(dns_sent.get("num_replies_error")) + _as_int(dns_rcvd.get("num_replies_error"))

    http_d = hd.get("http") or {}
    http_4xx = 0
    http_5xx = 0
    for side in ("sender", "receiver"):
        resp = ((http_d.get(side) or {}).get("response") or {})
        http_4xx += _as_int(resp.get("4xx"))
        http_5xx += _as_int(resp.get("5xx"))

    unreach = _as_int(hd.get("unreachable_flows.as_client")) + _as_int(hd.get("unreachable_flows.as_server"))
    return {
        "seen": True,
        "ip": hd.get("ip") or "",
        "mac": (hd.get("mac") or "").lower(),
        "name": hd.get("name") or hd.get("ip") or "",
        "score": _as_int(hd.get("score")),
        "active_flows": _as_int(hd.get("active_flows.as_client")) + _as_int(hd.get("active_flows.as_server")),
        "active_alerted_flows": _as_int(hd.get("active_alerted_flows")),
        "num_alerts": _as_int(hd.get("num_alerts")),
        "total_alerts": _as_int(hd.get("total_alerts")),
        "unreachable_flows": unreach,
        "blacklisted_flows": _as_int(hd.get("num_blacklisted_flows")),
        "bytes_sent": _as_int(hd.get("bytes.sent")),
        "bytes_rcvd": _as_int(hd.get("bytes.rcvd")),
        "throughput_bps": float(hd.get("throughput_bps") or 0.0),
        "tcp": tcp_h,
        "dns": {"ok": dns_ok, "error": dns_err},
        "http": {"4xx": http_4xx, "5xx": http_5xx},
        "apps": apps[:12],
    }


def _is_vpn_l7(l7_str):
    if not l7_str:
        return False
    parts = [p.strip().lower() for p in re.split(r'[./:]', l7_str) if p.strip()]
    return any(p in VPN_APPS for p in parts)


def _fmt_bps(bps):
    if bps >= 1e6:
        return f"{bps / 1e6:.1f} Mbps"
    if bps >= 1e3:
        return f"{bps / 1e3:.0f} Kbps"
    return f"{int(bps)} bps"


def _evaluate_findings(now, flows, alerts, hosts_by_ip, host_deep, rows):
    # Map IP -> netinv device record (for MAC, friendly display name, exception checks)
    dev_by_ip = {}
    for r in (rows or []):
        if r.get("ip"):
            dev_by_ip[r["ip"]] = r

    def resolve_dev(ip, fallback_name="", fallback_mac=""):
        d = dev_by_ip.get(ip)
        if d:
            return d.get("mac") or fallback_mac, d.get("display") or d.get("vendor") or fallback_name or ip
        h = hosts_by_ip.get(ip) or {}
        mac = h.get("mac") or fallback_mac or ""
        name = fallback_name or h.get("name") or ip
        return mac, name

    findings = []
    seen_keys = set()

    def add_finding(kind, level, ip, fallback_name, fallback_mac, title, msg, app=None, dst_ip=None, dst_name=None, dst_port=None, push=False, cooldown=6 * 3600):
        mac, name = resolve_dev(ip, fallback_name, fallback_mac)
        # Skip if muted in netinv Alert Exceptions
        if mac and health.is_excepted(mac, kind):
            return
        if health.is_excepted("*", kind):
            return
        fkey = f"{kind}:{mac or ip}:{dst_ip or app or ''}"
        if fkey in seen_keys:
            return
        seen_keys.add(fkey)
        findings.append({
            "kind": kind,
            "level": level,  # critical | warning
            "mac": mac,
            "ip": ip,
            "device": name,
            "title": title,
            "message": msg,
            "app": app or "",
            "dst_ip": dst_ip or "",
            "dst_name": dst_name or "",
            "dst_port": dst_port or None,
            "push": push,
            "ts": now,
        })
        if push and mac and (now - health.START >= 300):
            health.rule(
                f"ntop:{kind}:{mac}",
                True,
                now,
                cooldown,
                mac,
                kind,
                level,
                title,
                f"{name} ({ip}): {msg}",
                strict_cooldown=True,
            )

    # 1 & 2. Live flows: Blacklisted destinations + Outbound Consumer VPN/Proxy + Live Bandwidth per host
    host_live_bps = {}
    host_live_up_bps = {}
    host_top_app = {}
    vpn_by_ip = {}
    for fl in flows:
        cip = fl.get("cli_ip") or ""
        sip = fl.get("srv_ip") or ""
        if not config.is_lan_ip(cip):
            continue
        bps = float(fl.get("bps") or 0.0)
        l7 = fl.get("l7") or "Unknown"
        host_live_bps[cip] = host_live_bps.get(cip, 0.0) + bps
        # Estimate upload share from cli2srv breakdown if available
        c2s_pct = float(fl.get("cli2srv_pct") or 0.0) / 100.0
        host_live_up_bps[cip] = host_live_up_bps.get(cip, 0.0) + bps * c2s_pct
        prev_app = host_top_app.get(cip)
        if not prev_app or bps > prev_app[0]:
            host_top_app[cip] = (bps, l7, sip, fl.get("srv_name") or sip, fl.get("srv_port"))

        # Rule 1: Blacklisted active flow
        if fl.get("blacklisted") and sip and not _is_local_or_mcast(sip):
            add_finding(
                "ntop_blacklist", "critical", cip, fl.get("cli_name", ""), "",
                "Blacklisted destination",
                f"Active {l7} flow to threat-listed host {fl.get('srv_name') or sip}:{fl.get('srv_port') or ''}",
                app=l7, dst_ip=sip, dst_name=fl.get("srv_name") or sip, dst_port=fl.get("srv_port"),
                push=True, cooldown=4 * 3600,
            )

        # Rule 2: Outbound consumer VPN / proxy
        if _is_vpn_l7(l7) and sip and not _is_local_or_mcast(sip):
            cur = vpn_by_ip.get(cip)
            if not cur or bps > cur["bps"]:
                vpn_by_ip[cip] = {
                    "cli_name": fl.get("cli_name") or cip,
                    "l7": l7,
                    "bps": bps,
                    "bytes": int(fl.get("bytes") or 0),
                    "srv_ip": sip,
                    "srv_name": fl.get("srv_name") or sip,
                    "srv_port": fl.get("srv_port"),
                }

    for cip, v in vpn_by_ip.items():
        add_finding(
            "ntop_vpn", "warning", cip, v["cli_name"], "",
            "Outbound VPN / proxy detected",
            f"Using {v['l7']} via {v['srv_name']}:{v['srv_port'] or ''} ({_fmt_bps(v['bps'])})",
            app=v["l7"], dst_ip=v["srv_ip"], dst_name=v["srv_name"], dst_port=v["srv_port"],
            push=True, cooldown=12 * 3600,
        )

    # Rule 3: High-severity security/behavior flow alerts (last 30 min, excluding multicast/IoT noise)
    recent_cut = now - 1800
    for a in alerts:
        if (a.get("ts") or 0) < recent_cut:
            continue
        if a.get("severity") != "error" or (a.get("score") or 0) < 80:
            continue
        aname = (a.get("alert") or "").lower()
        l7_low = (a.get("l7") or "").lower()
        srv_ip = a.get("srv_ip") or ""
        cli_ip = a.get("cli_ip") or ""
        if not config.is_lan_ip(cli_ip):
            continue
        if any(n in aname for n in NOISY_ALERTS):
            continue
        if any(p in l7_low for p in ("igmp", "mdns", "ssdp", "lldp", "arp", "netbios")):
            continue
        if srv_ip and _is_local_or_mcast(srv_ip) and "scan" not in aname and "flood" not in aname:
            continue
        lvl = "critical" if (a.get("score") or 0) >= 150 or "blacklist" in aname or "malware" in aname else "warning"
        add_finding(
            "ntop_security", lvl, cli_ip, a.get("cli_name", ""), "",
            a.get("alert") or "Security flow alert",
            f"{a.get('l7') or 'Flow'} → {a.get('srv_name') or srv_ip} (score {a.get('score')})" + (f" · {a['desc'][:90]}" if a.get("desc") else ""),
            app=a.get("l7"), dst_ip=srv_ip if not _is_local_or_mcast(srv_ip) else "",
            dst_name=a.get("srv_name") or srv_ip, dst_port=a.get("srv_port"),
            push=True, cooldown=6 * 3600,
        )

    # Rules 4, 5, 6, 7: Per-host deep metrics (TCP loss/retrans, unreachable flows, DNS/HTTP errors, sustained bandwidth)
    active_ips = set(host_deep.keys()) | set(host_live_bps.keys())
    for cip in active_ips:
        if not config.is_lan_ip(cip):
            continue
        hd = host_deep.get(cip)
        if hd:
            # Also catch blacklisted host flows reported at host level
            if hd.get("blacklisted_flows", 0) > 0:
                add_finding(
                    "ntop_blacklist", "critical", cip, hd.get("name", ""), hd.get("mac", ""),
                    "Blacklisted destination",
                    f"{hd['blacklisted_flows']} blacklisted flow(s) detected by ntopng",
                    push=True, cooldown=4 * 3600,
                )

            # Compute recent delta since previous snapshot (resets cleanly if ntopng restarted)
            tcp = hd.get("tcp") or {}
            pkts = int(tcp.get("packets_total") or 0)
            retrans = int(tcp.get("retransmissions") or 0)
            retrans_rcvd = int(tcp.get("retrans_rcvd") or 0)
            retrans_sent = int(tcp.get("retrans_sent") or 0)
            lost = int(tcp.get("lost") or 0)
            dns_err = int((hd.get("dns") or {}).get("error") or 0)
            http_5xx = int((hd.get("http") or {}).get("5xx") or 0)
            unreach = int(hd.get("unreachable_flows") or 0)

            prev = _prev_host.get(cip)
            # Only advance baseline every ~5 minutes so delta reflects a meaningful 5-min window
            if prev and len(prev) >= 8 and pkts >= prev[1] and (now - prev[0]) >= 30:
                dpkts = pkts - prev[1]
                dretrans = max(0, retrans - prev[2])
                dlost = max(0, lost - prev[3])
                ddns = max(0, dns_err - prev[4])
                d5xx = max(0, http_5xx - prev[5])
                dunreach = max(0, unreach - prev[6])
                dretrans_rcvd = max(0, retrans_rcvd - prev[7])
                if (now - prev[0]) >= 300:
                    _prev_host[cip] = (now, pkts, retrans, lost, dns_err, http_5xx, unreach, retrans_rcvd)
            else:
                _prev_host[cip] = (now, pkts, retrans, lost, dns_err, http_5xx, unreach, retrans_rcvd)
                dpkts, dretrans, dlost, ddns, d5xx, dunreach, dretrans_rcvd = 0, 0, 0, 0, 0, 0, 0

            # Rule 4: High TCP packet loss (uses sequence-gap loss by default because ntopng 7.0 miscounts 0-byte pure ACKs as retrans)
            has_bidir_tcp = (hd.get("bytes_rcvd", 0) >= 500000) and ((retrans_rcvd + lost) > 0)
            eval_pct, eval_r, eval_l, eval_scope = None, 0, 0, ""
            if has_bidir_tcp and dpkts >= TCP_MIN_PKTS:
                if TCP_INCLUDE_RETRANS:
                    if (dretrans_rcvd + dlost) >= 25 or dretrans <= 4 * (dretrans_rcvd + dlost):
                        eval_pct = round(((dretrans + dlost) / dpkts) * 100.0, 2)
                        eval_r, eval_l, eval_scope = dretrans, dlost, "5m"
                elif dlost >= TCP_MIN_LOST:
                    eval_pct = round((dlost / dpkts) * 100.0, 2)
                    eval_r, eval_l, eval_scope = dretrans, dlost, "5m"
            elif has_bidir_tcp and pkts >= max(TCP_MIN_PKTS * 4, 12000) and hd.get("active_flows", 0) > 0:
                if TCP_INCLUDE_RETRANS:
                    if (retrans_rcvd + lost) >= 50 and retrans_sent <= 4 * (retrans_rcvd + lost):
                        eval_pct = float(tcp.get("issue_pct") or 0.0)
                        eval_r, eval_l, eval_scope = retrans, lost, "session"
                elif lost >= TCP_MIN_LOST * 2:
                    eval_pct = float(tcp.get("loss_pct") or 0.0)
                    eval_r, eval_l, eval_scope = retrans, lost, "session"

            if eval_pct is not None and eval_pct >= TCP_ISSUE_WARN_PCT:
                top_f = host_top_app.get(cip)
                app_nm = top_f[1] if top_f else ((hd.get("apps") or [{}])[0].get("name") or "")
                dst_ip = top_f[2] if (top_f and not _is_local_or_mcast(top_f[2])) else ""
                dst_nm = top_f[3] if top_f else ""
                dst_pt = top_f[4] if top_f else None
                severe = eval_pct >= TCP_ISSUE_PUSH_PCT
                lbl = "TCP retrans+loss" if TCP_INCLUDE_RETRANS else "TCP packet loss"
                add_finding(
                    "ntop_tcp_loss", "critical" if severe else "warning", cip, hd.get("name", ""), hd.get("mac", ""),
                    "Elevated TCP packet loss",
                    f"{eval_pct}% {lbl} ({eval_l} lost, {eval_r} retrans, {eval_scope})" + (f" · top app {app_nm}" if app_nm else ""),
                    app=app_nm, dst_ip=dst_ip, dst_name=dst_nm, dst_port=dst_pt,
                    push=severe, cooldown=6 * 3600,
                )

            # Rule 5: Active burst of unreachable / failed endpoints (UI-only, excludes gateway/DNS infra)
            if cip not in INFRA_IPS and dunreach >= UNREACH_MIN:
                top_f = host_top_app.get(cip)
                add_finding(
                    "ntop_unreachable", "warning", cip, hd.get("name", ""), hd.get("mac", ""),
                    "Repeated unreachable endpoints",
                    f"+{dunreach} unreachable flows in recent window (device retrying blocked or dead servers)",
                    app=top_f[1] if top_f else "",
                    push=False,
                )

            # Rule 6: Recent DNS / HTTP 5xx error burst (UI-only, excludes gateway/DNS infra)
            if cip not in INFRA_IPS and (ddns >= DNS_ERR_MIN or d5xx >= HTTP_5XX_MIN):
                parts = []
                if ddns >= DNS_ERR_MIN:
                    parts.append(f"DNS errors: +{ddns} (5m)")
                if d5xx >= HTTP_5XX_MIN:
                    parts.append(f"HTTP 5xx: +{d5xx} (5m)")
                add_finding(
                    "ntop_errors", "warning", cip, hd.get("name", ""), hd.get("mac", ""),
                    "DNS / HTTP error burst",
                    " · ".join(parts),
                    push=False,
                )

        # Rule 7: Sustained high bandwidth / upload saturation (3 consecutive polls = ~3 min)
        tot_bps = max(host_live_bps.get(cip, 0.0), float((hd or {}).get("throughput_bps") or 0.0))
        up_bps = host_live_up_bps.get(cip, 0.0)
        over_up = up_bps >= (BW_UP_MBPS * 1e6)
        over_tot = tot_bps >= (BW_TOT_MBPS * 1e6)
        if over_up or over_tot:
            _bw_streak[cip] = _bw_streak.get(cip, 0) + 1
            if _bw_streak[cip] >= BW_STREAK_POLLS:
                top_f = host_top_app.get(cip)
                app_nm = top_f[1] if top_f else ""
                dst_ip = top_f[2] if (top_f and not _is_local_or_mcast(top_f[2])) else ""
                dst_nm = top_f[3] if top_f else ""
                dst_pt = top_f[4] if top_f else None
                why = f"Sustained upload {_fmt_bps(up_bps)}" if over_up else f"Sustained throughput {_fmt_bps(tot_bps)}"
                add_finding(
                    "ntop_bandwidth", "warning", cip, (hd or {}).get("name", ""), (hd or {}).get("mac", ""),
                    "Sustained high bandwidth",
                    f"{why} for {_bw_streak[cip]}m" + (f" ({app_nm})" if app_nm else ""),
                    app=app_nm, dst_ip=dst_ip, dst_name=dst_nm, dst_port=dst_pt,
                    push=True, cooldown=6 * 3600,
                )
        else:
            _bw_streak.pop(cip, None)

    # Sort critical first, then by device
    findings.sort(key=lambda x: (0 if x["level"] == "critical" else 1, x["kind"], x["device"]))
    return findings


def poll():
    if not enabled():
        return
    ifid = urllib.parse.quote(NTOPNG_IFID)
    now = time.time()

    # 1. Interface overview
    iface = _get(f"/lua/rest/v2/get/interface/data.lua?ifid={ifid}") or {}
    tcp_pkt = iface.get("tcpPacketStats") or {}
    pkts_total = _as_int(iface.get("packets_download")) + _as_int(iface.get("packets_upload"))
    tcp_health = _compute_tcp_health(
        tcp_pkt.get("retransmissions", 0),
        tcp_pkt.get("lost", 0),
        tcp_pkt.get("out_of_order", 0),
        pkts_total,
    )
    thpt = iface.get("throughput") or {}
    iface_out = {
        "ifname": iface.get("ifname") or "vtnet1",
        "uptime": iface.get("uptime") or "",
        "uptime_sec": _as_int(iface.get("uptime_sec")),
        "num_flows": _as_int(iface.get("num_flows")),
        "num_hosts": _as_int(iface.get("num_hosts")),
        "num_local_hosts": _as_int(iface.get("num_local_hosts")),
        "bytes_total": _as_int(iface.get("bytes")),
        "bytes_download": _as_int(iface.get("bytes_download")),
        "bytes_upload": _as_int(iface.get("bytes_upload")),
        "bps_total": float(iface.get("throughput_bps") or 0.0),
        "bps_download": float((thpt.get("download") or {}).get("bps") or 0.0),
        "bps_upload": float((thpt.get("upload") or {}).get("bps") or 0.0),
        "pps_total": float(iface.get("throughput_pps") or 0.0),
        "alerted_flows": _as_int(iface.get("alerted_flows")),
        "alerted_flows_error": _as_int(iface.get("alerted_flows_error")),
        "alerted_flows_warning": _as_int(iface.get("alerted_flows_warning")),
        "alerted_flows_notice": _as_int(iface.get("alerted_flows_notice")),
        "engaged_alerts": _as_int(iface.get("engaged_alerts")),
        "tcp": tcp_health,
    }

    # 2. Interface TCP states
    try:
        tcp_states = _get(f"/lua/rest/v2/get/interface/tcp_stats.lua?ifid={ifid}") or []
    except Exception:
        tcp_states = []

    # 3. Network-wide L7 apps
    apps = []
    try:
        raw_apps = _get(f"/lua/rest/v2/get/interface/l7/data.lua?ifid={ifid}") or []
        tot_b = sum(_as_int((a.get("bytes") or {}).get("total")) for a in raw_apps) or 1
        for a in raw_apps:
            b = a.get("bytes") or {}
            p = a.get("packets") or {}
            app_info = a.get("application") or {}
            bt = _as_int(b.get("total"))
            apps.append({
                "name": app_info.get("name") or "Unknown",
                "id": app_info.get("id"),
                "breed": a.get("breed") or "",
                "bytes_total": bt,
                "bytes_sent": _as_int(b.get("sent")),
                "bytes_rcvd": _as_int(b.get("rcvd")),
                "packets_total": _as_int(p.get("total")),
                "num_flows": _as_int(a.get("tot_num_flows")),
                "pct": round(bt * 100.0 / tot_b, 1),
            })
        apps.sort(key=lambda x: x["bytes_total"], reverse=True)
    except Exception:
        apps = []
    try:
        _record_app_deltas(now, apps)
    except Exception:
        pass

    # 4. Active live flows (top 250) + live per-app bandwidth aggregation
    flows = []
    live_app_map = {}
    try:
        f_rsp = _get(f"/lua/rest/v2/get/flow/active.lua?ifid={ifid}&perPage=250") or {}
        for fl in (f_rsp.get("data") or []):
            cli = fl.get("client") or {}
            srv = fl.get("server") or {}
            proto = fl.get("protocol") or {}
            th = fl.get("thpt") or {}
            bd = fl.get("breakdown") or {}
            l7 = proto.get("l7") or "Unknown"
            bps = float(th.get("bps") or 0.0)
            b_tot = _as_int(fl.get("bytes"))
            flows.append({
                "l7": l7,
                "l4": proto.get("l4") or "",
                "cli_ip": cli.get("ip") or "",
                "cli_name": cli.get("name") or cli.get("ip") or "",
                "cli_port": cli.get("port") or 0,
                "srv_ip": srv.get("ip") or "",
                "srv_name": srv.get("name") or srv.get("ip") or "",
                "srv_port": srv.get("port") or 0,
                "bps": bps,
                "pps": float(th.get("pps") or 0.0),
                "bytes": b_tot,
                "cli2srv_pct": float(bd.get("cli2srv") or 0.0),
                "duration": _as_int(fl.get("duration")),
                "blacklisted": bool(cli.get("is_blacklisted") or srv.get("is_blacklisted")),
            })
            app_key = l7.split(".")[-1] if "." in l7 else l7
            ent = live_app_map.setdefault(app_key, {"name": app_key, "bps": 0.0, "bytes": 0, "flows": 0})
            ent["bps"] += bps
            ent["bytes"] += b_tot
            ent["flows"] += 1
        flows.sort(key=lambda x: (x["bps"], x["bytes"]), reverse=True)
    except Exception:
        flows = []
    live_apps = sorted(live_app_map.values(), key=lambda x: (x["bps"], x["bytes"]), reverse=True)[:15]

    # 5. Recent flow alerts (last 24h)
    alerts = []
    try:
        ep_begin = int(now - 86400)
        ep_end = int(now + 60)
        a_rsp = _get(
            f"/lua/rest/v2/get/flow/alert/list.lua?ifid={ifid}&perPage=40&epoch_begin={ep_begin}&epoch_end={ep_end}&sort=tstamp&order=desc"
        ) or {}
        for rec in (a_rsp.get("records") or []):
            ts_obj = rec.get("tstamp") or {}
            sev_obj = rec.get("severity") or {}
            l7_obj = rec.get("l7_proto") or {}
            cli_obj = rec.get("cli_ip") or {}
            srv_obj = rec.get("srv_ip") or {}
            tb_obj = rec.get("total_bytes") or {}
            sc_obj = rec.get("score") or {}
            msg_obj = rec.get("msg") or {}
            alerts.append({
                "ts": _as_int(ts_obj.get("value")),
                "severity": _sev_label(sev_obj.get("value")),
                "severity_val": _as_int(sev_obj.get("value")),
                "alert": rec.get("alert_name") or (rec.get("alert_id") or {}).get("label") or "Flow alert",
                "category": (rec.get("alert_category") or {}).get("label") or "",
                "l7": l7_obj.get("label") or (rec.get("proto") or {}).get("label") or "",
                "cli_ip": cli_obj.get("ip") or cli_obj.get("value") or "",
                "cli_name": cli_obj.get("name") or cli_obj.get("label") or cli_obj.get("ip") or "",
                "srv_ip": srv_obj.get("ip") or srv_obj.get("value") or "",
                "srv_name": srv_obj.get("name") or srv_obj.get("label") or srv_obj.get("ip") or "",
                "srv_port": (rec.get("srv_port") or {}).get("value") or "",
                "score": _as_int(sc_obj.get("value")),
                "bytes": _as_int(tb_obj.get("total_bytes")),
                "desc": _clean_html(msg_obj.get("description") or (rec.get("description") or {}).get("descr") or ""),
            })
        alerts.sort(key=lambda x: x["ts"], reverse=True)
    except Exception:
        alerts = []

    # 6. Active local hosts summary
    hosts_by_ip = {}
    hosts_by_mac = {}
    live_lan_ips = []
    try:
        h_rsp = _get(f"/lua/rest/v2/get/host/active.lua?ifid={ifid}&perPage=200") or {}
        for h in (h_rsp.get("data") or []):
            if not h.get("is_localhost") and not h.get("is_broadcast_domain"):
                continue
            ip = h.get("ip") or ""
            mac = (h.get("mac") or "").lower()
            sc = _as_int((h.get("score") or {}).get("total"))
            nf = _as_int((h.get("num_flows") or {}).get("total"))
            last_seen = _as_int(h.get("last_seen"))
            if ip and config.is_lan_ip(ip) and nf > 0 and last_seen and (now - last_seen) < 180:
                live_lan_ips.append(ip)
            by = h.get("bytes") or {}
            entry = {
                "ip": ip,
                "mac": mac,
                "name": h.get("name") or ip,
                "score": sc,
                "alerts": _as_int(h.get("num_alerts")),
                "flows": nf,
                "bytes_total": _as_int(by.get("total")),
                "bytes_sent": _as_int(by.get("sent")),
                "bytes_rcvd": _as_int(by.get("rcvd")),
                "blacklisted": bool(h.get("is_blacklisted")),
            }
            if ip:
                hosts_by_ip[ip] = entry
            if mac and mac != "00:00:00:00:00:00":
                hosts_by_mac[mac] = entry
        if live_lan_ips:
            health.note_alive_ips(live_lan_ips, now)
    except Exception:
        pass

    # 7. Parallel deep host inspection for top 25 active LAN hosts (for TCP loss, unreachable, DNS/HTTP errors)
    lan_candidates = sorted(
        [h for h in hosts_by_ip.values() if config.is_lan_ip(h["ip"]) and (h["flows"] > 0 or h["bytes_total"] > 100000)],
        key=lambda x: (x["flows"], x["bytes_total"]),
        reverse=True,
    )[:25]
    host_deep = {}
    if lan_candidates:
        def _fetch_one(ip):
            try:
                hd = _get(f"/lua/rest/v2/get/host/data.lua?ifid={ifid}&host={urllib.parse.quote(ip)}", timeout=4)
                return ip, _parse_host_deep(hd)
            except Exception:
                return ip, None
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for ip, parsed in ex.map(lambda h: _fetch_one(h["ip"]), lan_candidates):
                if parsed:
                    host_deep[ip] = parsed

    # 8. Evaluate active findings (with Alert Exceptions + push notifications for high-confidence rules)
    try:
        rows = _rows_fn() if _rows_fn else []
    except Exception:
        rows = []
    findings = _evaluate_findings(now, flows, alerts, hosts_by_ip, host_deep, rows)

    # 9. Compute overall App Health score (0-100)
    score = 100
    reasons = []
    if tcp_health["issue_pct"] >= 4.0:
        score -= 25
        reasons.append(f"TCP retrans+loss {tcp_health['issue_pct']}%")
    elif tcp_health["issue_pct"] >= 1.5:
        score -= 10
        reasons.append(f"TCP retrans+loss {tcp_health['issue_pct']}%")
    elif tcp_health["retrans_pct"] >= 0.8:
        score -= 4
        reasons.append(f"TCP retrans {tcp_health['retrans_pct']}%")

    crit_f = sum(1 for f in findings if f["level"] == "critical")
    warn_f = sum(1 for f in findings if f["level"] == "warning")
    if crit_f:
        score -= min(30, crit_f * 15)
        reasons.append(f"{crit_f} critical finding(s)")
    if warn_f:
        score -= min(18, warn_f * 5)
        reasons.append(f"{warn_f} active finding(s)")

    err_flows = iface_out["alerted_flows_error"]
    tot_flows = max(iface_out["num_flows"], 1)
    if (err_flows / tot_flows) >= 0.25:
        score -= 10
        reasons.append(f"{err_flows} error-alerted flows")

    score = max(0, min(100, int(round(score))))
    label = "healthy" if score >= 85 else ("watch" if score >= 65 else "attention")

    health_summary = {
        "score": score,
        "label": label,
        "reasons": reasons or ["TCP and application flows look healthy"],
        "tcp_issue_pct": tcp_health["issue_pct"],
        "retrans_pct": tcp_health["retrans_pct"],
        "loss_pct": tcp_health["loss_pct"],
        "active_flows": iface_out["num_flows"],
        "alerted_flows": iface_out["alerted_flows"],
        "alerted_flows_error": err_flows,
        "findings_total": len(findings),
        "findings_critical": crit_f,
        "top_app": apps[0]["name"] if apps else None,
        "top_live_app": live_apps[0]["name"] if live_apps else None,
    }

    with _lock:
        _state["last_poll"] = now
        _state["error"] = None
        _state["interface"] = iface_out
        _state["tcp_states"] = tcp_states
        _state["apps"] = apps[:40]
        _state["live_apps"] = live_apps
        _state["flows"] = flows[:120]
        _state["alerts"] = alerts[:30]
        _state["hosts_by_ip"] = hosts_by_ip
        _state["hosts_by_mac"] = hosts_by_mac
        _state["host_deep"] = host_deep
        _state["findings"] = findings
        _state["health"] = health_summary


def _active_unmuted_findings():
    with _lock:
        flist = list(_state["findings"])
    out = []
    for f in flist:
        mac = f.get("mac") or ""
        kind = f.get("kind") or ""
        if (mac and health.is_excepted(mac, kind)) or health.is_excepted("*", kind):
            continue
        out.append(f)
    return out


def attach(rows):
    with _lock:
        by_ip = _state["hosts_by_ip"]
        by_mac = _state["hosts_by_mac"]
    findings = _active_unmuted_findings()
    f_by_mac = {}
    f_by_ip = {}
    for f in findings:
        if f.get("mac"):
            f_by_mac.setdefault(f["mac"], []).append(f)
        if f.get("ip"):
            f_by_ip.setdefault(f["ip"], []).append(f)

    for r in rows:
        ip = r.get("ip") or ""
        mac = (r.get("mac") or "").lower()
        h = by_ip.get(ip) or by_mac.get(mac)
        if h:
            r["ntop"] = {
                "score": h["score"],
                "alerts": h["alerts"],
                "flows": h["flows"],
                "bytes_total": h["bytes_total"],
                "blacklisted": h["blacklisted"],
            }
        # Attach unmuted ntopng findings into device anomalies (for table badges + Anomalies filter chip)
        df = f_by_mac.get(mac) or f_by_ip.get(ip) or []
        if df and isinstance(r.get("health"), dict):
            an = list(r["health"].get("anomalies") or [])
            reasons = list(r["health"].get("reasons") or [])
            for x in df:
                an.append({"kind": x["kind"], "msg": x["message"]})
                reasons.append(f"{x['title']}: {x['message']}")
            r["health"]["anomalies"] = an
            r["health"]["reasons"] = reasons


def summary():
    findings = _active_unmuted_findings()
    with _lock:
        ah = dict(_state["health"]) if _state["health"] else None
        if ah is not None:
            ah["findings_total"] = len(findings)
            ah["findings_critical"] = sum(1 for f in findings if f["level"] == "critical")
        return {
            "enabled": enabled(),
            "last_ntopng": _state["last_poll"],
            "ntopng_error": _state["error"],
            "app_health": ah,
        }


def overview():
    findings = _active_unmuted_findings()
    with _lock:
        top_hosts = sorted(
            _state["hosts_by_ip"].values(),
            key=lambda x: (x["score"], x["bytes_total"]),
            reverse=True,
        )[:25]
        ah = dict(_state["health"]) if _state["health"] else {}
        if ah:
            ah["findings_total"] = len(findings)
            ah["findings_critical"] = sum(1 for f in findings if f["level"] == "critical")
        apps_ranges, hist_span = _query_app_ranges(time.time())
        return {
            "enabled": enabled(),
            "last_poll": _state["last_poll"],
            "error": _state["error"],
            "health": ah,
            "interface": _state["interface"],
            "tcp_states": _state["tcp_states"],
            "apps": _state["apps"],
            "apps_ranges": apps_ranges,
            "history_span_sec": hist_span,
            "live_apps": _state["live_apps"],
            "flows": _state["flows"],
            "alerts": _state["alerts"],
            "top_hosts": top_hosts,
            "findings": findings,
        }


def device_health(ip):
    if not enabled() or not ip:
        return None
    now = time.time()
    cached = _dev_cache.get(ip)
    if cached and (now - cached[0]) < DEVICE_CACHE_TTL:
        return cached[1]
    ifid = urllib.parse.quote(NTOPNG_IFID)
    hip = urllib.parse.quote(ip)
    try:
        hd = _get(f"/lua/rest/v2/get/host/data.lua?ifid={ifid}&host={hip}", timeout=6)
    except Exception as e:
        return {"error": str(e)[:180]}
    res = _parse_host_deep(hd)
    if not res:
        return {"seen": False}

    # Live active flows for this device
    dev_flows = []
    try:
        f_rsp = _get(f"/lua/rest/v2/get/flow/active.lua?ifid={ifid}&host={hip}&perPage=15", timeout=5) or {}
        for fl in (f_rsp.get("data") or []):
            cli = fl.get("client") or {}
            srv = fl.get("server") or {}
            proto = fl.get("protocol") or {}
            th = fl.get("thpt") or {}
            peer = srv if (cli.get("ip") == ip) else cli
            dev_flows.append({
                "l7": proto.get("l7") or "Unknown",
                "l4": proto.get("l4") or "",
                "peer": peer.get("name") or peer.get("ip") or "",
                "peer_ip": peer.get("ip") or "",
                "port": srv.get("port") or 0,
                "bps": float(th.get("bps") or 0.0),
                "bytes": _as_int(fl.get("bytes")),
                "duration": _as_int(fl.get("duration")),
                "blacklisted": bool(cli.get("is_blacklisted") or srv.get("is_blacklisted")),
            })
        dev_flows.sort(key=lambda x: (x["bps"], x["bytes"]), reverse=True)
    except Exception:
        dev_flows = []

    res["flows"] = dev_flows[:12]
    _dev_cache[ip] = (now, res)
    return res


def start(rows_fn=None):
    global _rows_fn
    _rows_fn = rows_fn
    if not enabled():
        return

    def _run():
        while True:
            try:
                poll()
            except Exception as e:
                with _lock:
                    _state["error"] = str(e)[:200]
            time.sleep(NTOPNG_INTERVAL)

    threading.Thread(target=_run, daemon=True).start()
