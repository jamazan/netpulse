#!/usr/bin/env python3
"""analytics.py - phase 2 of the device-health layer.

  * per-device baselines (median/MAD of latency and throughput from 5-minute samples)
  * anomaly detection against those baselines (latency, traffic spike, gone quiet)
  * roaming / band analysis from the node+band recorded in every sample
  * service levels (SLEs): connectivity, stability, latency, wifi, mesh
  * weekly digest delivered through Home Assistant
"""
import os, re, re, time, statistics, threading
from collections import defaultdict, Counter
import health

DAY = 86400
MIN_BASE_SAMPLES = int(os.environ.get("MIN_BASE_SAMPLES", "288"))     # ~24h of 5-min samples
RECENT_S = 20 * 60
MIN_HOUR_SAMPLES = int(os.environ.get("MIN_HOUR_SAMPLES", "120"))  # pooled samples (hour +/- 1) needed for a time-of-day baseline
BASE_DAYS = int(os.environ.get("BASE_DAYS", "14"))                    # history used for baselines (two weekends)
ROAM_NODE_MAX = int(os.environ.get("ROAM_NODE_MAX", "8"))
ROAM_BAND_MAX = int(os.environ.get("ROAM_BAND_MAX", "8"))
TRAFFIC_MIN_KBPS = float(os.environ.get("TRAFFIC_MIN_KBPS", "250"))
ANOMALY_ALERTS_PER_HOUR = int(os.environ.get("ANOMALY_ALERTS_PER_HOUR", "5"))
LATENCY_MIN_MS = float(os.environ.get("LATENCY_MIN_MS", "200"))                # ignore latency anomalies below this (main/wired)
IOT_LATENCY_MIN_MS = float(os.environ.get("IOT_LATENCY_MIN_MS", "450"))        # higher floor for 2.4 GHz power-saving IoT devices
LATENCY_MIN_SAMPLES = int(os.environ.get("LATENCY_MIN_SAMPLES", "3"))          # sustained 5-min samples required before latency alerting
ANOMALY_COOLDOWN = int(float(os.environ.get("ANOMALY_COOLDOWN_HOURS", "12")) * 3600)
# networks whose SSID is 2.4 GHz only, so "stuck on 2.4" is expected there and never an anomaly
BAND_LOCKED_NETWORKS = {"iot"}
IOT_VENDOR_RE = re.compile(
    r"(?:wyze|tuya|espressif|ecobee|switchbot|shelly|sonoff|govee|meross|tp-link|lifx|signify|philips|chamberlain|myq|ring|august|dreo|bambu|prusa)",
    re.I,
)


def is_iot_device(r):
    if (r.get("network") in BAND_LOCKED_NETWORKS) or ("2_4" in (r.get("conn") or "").lower()):
        return True
    ip = r.get("ip") or ""
    if ip.startswith("10.0.0."):
        try:
            last = int(ip.rsplit(".", 1)[1])
            if 81 <= last <= 121:
                return True
        except ValueError:
            pass
    v = (r.get("vendor") or "")
    if v and IOT_VENDOR_RE.search(v):
        # exclude Deco mesh nodes & routers
        nm = " ".join(str(r.get(k) or "") for k in ("name", "label", "dhcp_name", "display")).lower()
        if "deco" not in nm:
            return True
    return False
DIGEST_DOW = int(os.environ.get("DIGEST_DOW", "6"))                   # Monday=0 ... Sunday=6
DIGEST_HOUR = int(os.environ.get("DIGEST_HOUR", "9"))
START = time.time()


def tidy_node_name(n):
    """Home Assistant's Deco integration double-prefixes node names ('Hallway Deco Hallway') and can repeat
    words ('Deco_1EC8 Deco Deco Deco ...'). Collapse both for display; stored data stays as HA reported it."""
    if not n:
        return n
    n = re.sub(r"\b(\w+)(?:\s+\1\b)+", r"\1", n, flags=re.I)
    m = re.fullmatch(r"(.+?)\s+Deco\s+\1", n, flags=re.I)
    return (m.group(1) if m else n).strip()

DB = L = None
_cache = {}

SCHEMA = """
CREATE TABLE IF NOT EXISTS anomaly_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, mac TEXT, kind TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS sle_log(ts REAL PRIMARY KEY, connectivity REAL, stability REAL, latency REAL, wifi REAL, mesh REAL);
"""


def init(db, lock):
    global DB, L
    DB, L = db, lock
    with L:
        DB.executescript(SCHEMA)
        DB.commit()


def cached(key, ttl, fn):
    now = time.time()
    c = _cache.get(key)
    if c and now - c[0] < ttl:
        return c[1]
    v = fn()
    _cache[key] = (now, v)
    return v


def pct(xs, p):
    s = sorted(xs)
    return s[min(len(s) - 1, int(round((p / 100.0) * (len(s) - 1))))]


TP_SQL = "CASE WHEN down IS NULL AND up IS NULL THEN NULL ELSE COALESCE(down,0)+COALESCE(up,0) END"


# ---------------------------------------------------------------- baselines
def _rtt_stats(x):
    m = statistics.median(x)
    return {"n": len(x), "med": m, "mad": statistics.median([abs(v - m) for v in x]), "p95": pct(x, 95)}


def _tp_stats(y):
    return {"n": len(y), "med": statistics.median(y), "p10": pct(y, 10), "p99": pct(y, 99)}


def _daytype(lt):
    return "weekend" if lt.tm_wday >= 5 else "weekday"


def pick(base, kind, ts=None):
    """Most specific baseline for kind ('rtt' or 'tp') at time ts (default now): the same hour on the same day type
    (weekday/weekend), else the same hour on any day, else the flat figures."""
    lt = time.localtime(ts)
    hr = lt.tm_hour
    return ((base.get("daytype", {}).get(_daytype(lt), {}).get(hr) or {}).get(kind)
            or (base.get("hourly", {}).get(hr) or {}).get(kind)
            or base.get(kind))


def _at(st):
    if st.get("dt"):
        return " for this time on " + ("weekends" if st["dt"] == "weekend" else "weekdays")
    return " for this time of day" if st.get("tod") else ""


def _compute_baselines():
    now = time.time()
    with L:
        rows = DB.execute(f"SELECT mac,ts,rtt,{TP_SQL} AS tp FROM samples WHERE ts>=? AND ts<?",
                          (now - BASE_DAYS * DAY, now - RECENT_S)).fetchall()
    rt, tp = defaultdict(list), defaultdict(list)
    # mac -> (scope, local hour) -> values; scope is None (any day), "weekday" or "weekend"
    rth = defaultdict(lambda: defaultdict(list))
    tph = defaultdict(lambda: defaultdict(list))
    for r in rows:
        lt = time.localtime(r["ts"])
        hr, dt = lt.tm_hour, _daytype(lt)
        if r["rtt"] is not None:
            rt[r["mac"]].append(r["rtt"])
            rth[r["mac"]][(None, hr)].append(r["rtt"])
            rth[r["mac"]][(dt, hr)].append(r["rtt"])
        if r["tp"] is not None:
            tp[r["mac"]].append(r["tp"])
            tph[r["mac"]][(None, hr)].append(r["tp"])
            tph[r["mac"]][(dt, hr)].append(r["tp"])
    out = {}
    for mac in set(rt) | set(tp):
        b = {}
        x, y = rt.get(mac, []), tp.get(mac, [])
        if len(x) >= MIN_BASE_SAMPLES:
            b["rtt"] = _rtt_stats(x)
        if len(y) >= MIN_BASE_SAMPLES:
            b["tp"] = _tp_stats(y)
        hourly, daytype = {}, {"weekday": {}, "weekend": {}}
        for scope in (None, "weekday", "weekend"):
            for hr in range(24):
                near = [(hr - 1) % 24, hr, (hr + 1) % 24]      # pool the neighbouring hours for stability
                e = {}
                for kind, src, fn in (("rtt", rth, _rtt_stats), ("tp", tph, _tp_stats)):
                    if kind not in b:
                        continue
                    vals = [v for k in near for v in src[mac].get((scope, k), [])]
                    if len(vals) >= MIN_HOUR_SAMPLES:
                        e[kind] = dict(fn(vals), tod=True, **({"dt": scope} if scope else {}))
                if e:
                    (hourly if scope is None else daytype[scope])[hr] = e
        if hourly:
            b["hourly"] = hourly
        daytype = {k: v for k, v in daytype.items() if v}
        if daytype:
            b["daytype"] = daytype
        if b:
            out[mac] = b
    return out


def baselines():
    return cached("base", 600, _compute_baselines)


def _compute_recent():
    now = time.time()
    with L:
        rows = DB.execute(f"SELECT mac,rtt,{TP_SQL} AS tp FROM samples WHERE ts>=?", (now - RECENT_S,)).fetchall()
    out = defaultdict(lambda: {"rtt": [], "tp": []})
    for r in rows:
        if r["rtt"] is not None:
            out[r["mac"]]["rtt"].append(r["rtt"])
        if r["tp"] is not None:
            out[r["mac"]]["tp"].append(r["tp"])
    return out


def recent():
    return cached("recent", 60, _compute_recent)


# ---------------------------------------------------------------- anomaly detection
def detect(base, rec, is_iot=False):
    """base: baseline dict for one device; rec: {'rtt': [...], 'tp': [...]} recent samples.
    Compares against the baseline for the current hour of day when there is enough history, else the flat one."""
    out = []
    b, r = pick(base, "rtt"), rec.get("rtt", [])
    min_ms = IOT_LATENCY_MIN_MS if is_iot else LATENCY_MIN_MS
    mult = 3 if is_iot else 2
    if b and len(r) >= LATENCY_MIN_SAMPLES:
        cur = statistics.median(r)
        mad = max(b["mad"], 0.1 * b["med"], 0.5)
        if cur >= min_ms and cur > b["med"] + max(6 * mad, 20) and cur >= mult * b["med"]:
            out.append(("latency", f"latency {cur:.0f} ms vs usual {b['med']:.0f} ms{_at(b)}"))
    t, rt = pick(base, "tp"), rec.get("tp", [])
    if t and len(rt) >= 2:
        cur = statistics.median(rt)
        if cur >= TRAFFIC_MIN_KBPS and cur > max(2 * t["p99"], 10 * t["med"]):
            out.append(("traffic", f"traffic {cur:.0f} KB/s vs usual {t['med']:.0f} KB/s (peak {t['p99']:.0f}){_at(t)}"))
        if t["med"] >= 50 and t["p10"] >= 10 and max(rt) < 1:
            out.append(("quiet", f"unusually quiet: no traffic, normally about {t['med']:.0f} KB/s{_at(t)}"))
    return out


# ---------------------------------------------------------------- roaming
def band_of(conn):
    c = (conn or "").lower().strip()
    if not c or c == "undefined":
        return None
    if "wired" in c:
        return "wired"
    if "2_4" in c or "2.4" in c:
        return "2.4"
    return "5/6"


def _compute_roaming():
    now = time.time()
    with L:
        rows = DB.execute("SELECT mac,ts,node,conn FROM samples WHERE ts>=? AND node IS NOT NULL AND conn IS NOT NULL "
                          "AND conn NOT IN ('', 'undefined') ORDER BY mac,ts", (now - 7 * DAY,)).fetchall()
    per = defaultdict(list)
    for r in rows:
        per[r["mac"]].append((r["ts"], r["node"], band_of(r["conn"])))
    out = {}
    for mac, seq in per.items():
        d24 = [x for x in seq if x[0] >= now - DAY]
        wl = [x for x in d24 if x[2] not in ("wired", None)]
        node_changes = sum(1 for a, b in zip(wl, wl[1:]) if a[1] != b[1])
        band_changes = sum(1 for a, b in zip(wl, wl[1:]) if a[2] != b[2])
        pct24 = (sum(1 for x in wl if x[2] == "2.4") / len(wl)) if wl else None
        ever56 = any(x[2] == "5/6" for x in seq)
        tail = seq[-72:]  # last ~6h
        downgrade = ever56 and len(tail) >= 72 and all(x[2] == "2.4" for x in tail)
        out[mac] = {"node_changes_24h": node_changes, "band_changes_24h": band_changes, "pct_24ghz_24h": pct24,
                    "nodes_24h": sorted({x[1] for x in d24}), "downgraded_24ghz": downgrade, "samples_24h": len(d24)}
    return out


def roaming():
    return cached("roam", 300, _compute_roaming)


# ---------------------------------------------------------------- attach to device rows
def _label(s):
    return "healthy" if s >= 85 else "watch" if s >= 60 else "attention"


def attach(rows):
    base, rec, roam = baselines(), recent(), roaming()
    for r in rows:
        h = r.get("health")
        if h is None:
            continue
        mac = r["mac"]
        an = []
        is_iot = is_iot_device(r)
        if r["kind"] != "deco" and r["online"]:
            an += detect(base.get(mac, {}), rec.get(mac, {}), is_iot=is_iot)
        rm = roam.get(mac)
        h["roam"] = rm
        if rm and r["online"] and band_of(r.get("conn")) != "wired":
            if (not r.get("mobile")) and h.get("always_on") and rm["node_changes_24h"] >= ROAM_NODE_MAX:
                an.append(("roaming", f"switched mesh nodes {rm['node_changes_24h']} times in 24h"))
            if (h.get("always_on") or r.get("mobile")) and rm["band_changes_24h"] >= ROAM_BAND_MAX and r.get("network") not in BAND_LOCKED_NETWORKS:
                an.append(("band", f"changed Wi-Fi band {rm['band_changes_24h']} times in 24h"))
            if (h.get("always_on") or r.get("mobile")) and rm["downgraded_24ghz"] and r.get("network") not in BAND_LOCKED_NETWORKS:
                an.append(("downgrade", "stuck on 2.4 GHz for 6h+ although it has used 5/6 GHz"))
        h["anomalies"] = [{"kind": k, "msg": m} for k, m in an]
        b = base.get(mac, {})
        rb, tb = pick(b, "rtt") or {}, pick(b, "tp") or {}
        h["baseline"] = {"rtt_med": rb.get("med"), "tp_med": tb.get("med"), "tp_p99": tb.get("p99"),
                         "tod": bool(rb.get("tod") or tb.get("tod")), "dt": rb.get("dt") or tb.get("dt")}
        if an and h.get("score") is not None:
            h["score"] = max(0, h["score"] - min(25, 10 * len(an)))
            h["label"] = _label(h["score"])
            h["reasons"] = list(h.get("reasons", [])) + [m for _, m in an]
    return rows


# ---------------------------------------------------------------- service levels
def _ratio(ok, total):
    return {"pct": None if total == 0 else round(100.0 * ok / total, 1), "ok": ok, "total": total}


def sle(rows):
    cl = [r for r in rows if r["kind"] != "deco"]
    ao = [r for r in cl if r["health"].get("always_on")]
    scored = [r for r in cl if r["online"] and r["health"]["score"] is not None]
    stab = [r for r in scored if not r.get("mobile")]
    kinds = lambda r: {a["kind"] for a in r["health"].get("anomalies", [])}
    lat = [r for r in scored if r["health"]["icmp"] and not r.get("mobile")]
    wl = [r for r in scored if "wired" not in (r.get("conn") or "").lower() and r.get("conn")]
    nodes = [r for r in rows if r["kind"] == "deco"]
    return {
        "connectivity": _ratio(sum(1 for r in ao if r["online"]), len(ao)),
        "stability": _ratio(sum(1 for r in stab if r["health"]["flaps_24h"] < 3), len(stab)),
        "latency": _ratio(sum(1 for r in lat if "latency" not in kinds(r) and (r["health"]["loss_24h"] or 0) < 5), len(lat)),
        "wifi": _ratio(sum(1 for r in wl if not (kinds(r) & {"roaming", "band", "downgrade"})), len(wl)),
        "mesh": _ratio(sum(1 for r in nodes if r["in_deco"] and (r.get("backhaul") or {}).get("status") != "weak"), len(nodes)),
        "clients_per_node": dict(Counter(r["node"] for r in cl if r["online"] and r.get("node"))),
    }


def snapshot_sle(rows):
    s = sle(rows)
    with L:
        DB.execute("INSERT OR REPLACE INTO sle_log VALUES(?,?,?,?,?,?)",
                   (time.time(), s["connectivity"]["pct"], s["stability"]["pct"], s["latency"]["pct"],
                    s["wifi"]["pct"], s["mesh"]["pct"]))
        DB.execute("DELETE FROM sle_log WHERE ts<?", (time.time() - 90 * DAY,))
        DB.commit()


# ---------------------------------------------------------------- anomaly alerts
def alerts_tick(rows):
    now = time.time()
    if now - START < 300:
        return
    with L:
        sent_last_hour = DB.execute("SELECT COUNT(*) FROM alerts WHERE kind LIKE 'anomaly_%' AND sent=1 AND ts>=?",
                                    (now - 3600,)).fetchone()[0]
    budget = max(0, ANOMALY_ALERTS_PER_HOUR - sent_last_hour)
    titles = {"latency": "Latency anomaly", "traffic": "Traffic anomaly", "quiet": "Device gone quiet",
              "roaming": "Mesh roaming", "band": "Wi-Fi band flapping", "downgrade": "Stuck on 2.4 GHz"}
    for r in rows:
        h = r.get("health") or {}
        if r["kind"] == "deco" or not h.get("always_on"):
            continue
        mac = r["mac"]
        name = r.get("display") or r.get("vendor") or mac
        who = f"{name} ({r.get('ip') or mac})"
        present = {a["kind"]: a["msg"] for a in h.get("anomalies", [])}
        for kind, title in titles.items():
            key = f"anom:{kind}:{mac}"
            cond = kind in present and not health.is_excepted(mac, f"anomaly_{kind}")
            with L:
                st = DB.execute("SELECT last_ts,active FROM alert_state WHERE key=?", (key,)).fetchone()
            was = bool(st and st["active"])
            last = st["last_ts"] if st else 0
            if cond and not was:
                if now - last < ANOMALY_COOLDOWN:
                    continue  # still inside cooldown; do not log or consume hourly budget
                if budget <= 0:
                    continue  # hourly cap reached; try again next tick
                budget -= 1
                with L:
                    DB.execute("INSERT INTO anomaly_log(ts,mac,kind,message) VALUES(?,?,?,?)",
                               (now, mac, kind, present[kind]))
                    DB.commit()
            health.rule(key, cond, now, ANOMALY_COOLDOWN, mac, f"anomaly_{kind}", "warning", title, f"{who}: {present.get(kind, '')}",
                        clear=True, strict_cooldown=True)


# ---------------------------------------------------------------- digest
def build_digest(rows, days=7):
    now = time.time()
    since = now - days * DAY
    cl = [r for r in rows if r["kind"] != "deco"]
    nodes = [r for r in rows if r["kind"] == "deco"]
    s = sle(rows)
    nm = lambda mac: next((r.get("display") or r.get("vendor") or mac for r in rows if r["mac"] == mac), mac)
    with L:
        flappers = DB.execute("SELECT mac,COUNT(*) c FROM events WHERE type='offline' AND baseline=0 AND ts>=? "
                              "GROUP BY mac ORDER BY c DESC LIMIT 5", (since,)).fetchall()
        anoms = DB.execute("SELECT mac,kind,message,ts FROM anomaly_log WHERE ts>=? ORDER BY ts DESC LIMIT 8", (since,)).fetchall()
        t0 = DB.execute("SELECT MIN(ts) FROM events").fetchone()[0] or now
        new = DB.execute("SELECT mac,name,dhcp_name,label,vendor,ip FROM devices WHERE first_seen>=? AND first_seen>? AND kind!='deco'",
                         (since, t0 + 3600)).fetchall()
    pc = lambda k: "n/a" if s[k]["pct"] is None else f"{s[k]['pct']}%"
    L1 = [f"Network digest for the week ending {time.strftime('%a %b %d')}",
          f"{len(cl)} devices known, {sum(1 for r in cl if r['online'])} online now. "
          f"Deco nodes: {sum(1 for r in nodes if r['in_deco'])}/{len(nodes)} up.",
          f"Service levels: connectivity {pc('connectivity')}, stability {pc('stability')}, latency {pc('latency')}, "
          f"Wi-Fi {pc('wifi')}, mesh {pc('mesh')}."]
    bad = [r for r in nodes if not r["in_deco"]]
    if bad:
        L1.append("Nodes down now: " + ", ".join(r.get("display") or r["mac"] for r in bad) + ".")
    if flappers:
        L1.append("Most drop-outs: " + ", ".join(f"{nm(f['mac'])} x{f['c']}" for f in flappers) + ".")
    low = sorted([r for r in cl if r["health"]["score"] is not None and r["health"]["score"] < 85],
                 key=lambda r: r["health"]["score"])[:5]
    if low:
        L1.append("Lowest health now: " + "; ".join(
            f"{r.get('display') or r['mac']} ({r['health']['score']}: {', '.join(r['health']['reasons'][:2])})" for r in low) + ".")
    if anoms:
        L1.append(f"Anomalies this week ({len(anoms)}): " + "; ".join(f"{nm(a['mac'])} - {a['message']}" for a in anoms[:5]) + ".")
    if new:
        L1.append("New devices: " + ", ".join(f"{n['label'] or n['dhcp_name'] or n['name'] or n['vendor'] or n['mac']} ({n['ip']})" for n in new) + ".")
    if len(L1) == 3:
        L1.append("Nothing needs attention.")
    return "\n".join(L1)


def send_digest(rows):
    text = build_digest(rows)
    health.fire("digest:" + time.strftime("%Y-%m-%d"), "", "digest", "info", "Weekly network digest", text)
    return text


# ---------------------------------------------------------------- device detail
def device_detail(mac, rows, days=7, bucket=1800):
    r = next((x for x in rows if x["mac"] == mac), None)
    now = time.time()
    with L:
        raw = DB.execute("SELECT ts,rtt,loss,down,up,node,conn FROM samples WHERE mac=? AND ts>=? ORDER BY ts",
                         (mac, now - days * DAY)).fetchall()
        ev = [dict(x) for x in DB.execute("SELECT ts,type,baseline FROM events WHERE mac=? AND ts>=? ORDER BY ts",
                                          (mac, now - days * DAY))]
    groups = {}
    for s in raw:
        groups.setdefault(int(s["ts"] // bucket), []).append(s)
    base = baselines().get(mac, {})

    def mean(xs, k):
        v = [x[k] for x in xs if x[k] is not None]
        return sum(v) / len(v) if v else None

    out = []
    for g in sorted(groups):
        xs = groups[g]
        down, up, last = mean(xs, "down"), mean(xs, "up"), xs[-1]
        ts = mean(xs, "ts")
        rb, tb = pick(base, "rtt", ts) or {}, pick(base, "tp", ts) or {}
        out.append({"ts": ts, "rtt": mean(xs, "rtt"), "loss": mean(xs, "loss"), "down": down, "up": up,
                    "tp": None if down is None and up is None else (down or 0) + (up or 0),
                    "node": tidy_node_name(last["node"]), "band": band_of(last["conn"]) if last["conn"] else None,
                    "u_rtt": rb.get("med"), "hi_rtt": rb.get("p95"), "u_tp": tb.get("med"), "hi_tp": tb.get("p99")})
    return {"device": r, "events": ev, "samples": out, "bucket": bucket, "baseline": base,
            "baseline_now": {"rtt": pick(base, "rtt"), "tp": pick(base, "tp")}}


# ---------------------------------------------------------------- loops
def start(rows_fn):
    def guard(n, fn):
        try:
            fn()
        except Exception as e:
            print(f"[analytics] {n} error: {e}", flush=True)

    def tick():
        time.sleep(90)
        n = 0
        while True:
            rows = rows_fn()
            guard("alerts", lambda: alerts_tick(rows))
            n += 1
            if n % 60 == 0:
                guard("sle_snapshot", lambda: snapshot_sle(rows))
            lt = time.localtime()
            today = time.strftime("%Y-%m-%d", lt)
            if lt.tm_wday == DIGEST_DOW and lt.tm_hour == DIGEST_HOUR and time.time() - START > 300:
                with L:
                    last = DB.execute("SELECT v FROM meta WHERE k='last_digest'").fetchone()
                if not last or last["v"] != today:
                    guard("digest", lambda: send_digest(rows))
                    with L:
                        DB.execute("INSERT INTO meta(k,v) VALUES('last_digest',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (today,))
                        DB.commit()
            time.sleep(60)

    threading.Thread(target=tick, daemon=True).start()
