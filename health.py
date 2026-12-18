#!/usr/bin/env python3
"""health.py - availability history, latency probes, health scoring and alerting for netinv.

Phase 1 of the device-health layer:
  * state tracking  -> events table (online/offline transitions, debounced)
  * probing         -> ICMP latency/loss per device, 5-minute samples with Deco throughput
  * scoring         -> per-device health score + reasons, always-on baselining
  * alerting        -> rules evaluated every minute, delivered via Home Assistant notify
"""
import os, re, json, time, statistics, subprocess, threading, urllib.request, concurrent.futures as cf
from collections import defaultdict
import config
import notifiers

DAY = 86400
PING_INTERVAL = int(os.environ.get("PING_INTERVAL", "60"))
SAMPLE_EVERY = int(os.environ.get("SAMPLE_EVERY", "300"))
ALWAYS_ON_DAYS = float(os.environ.get("ALWAYS_ON_DAYS", "3"))
ALWAYS_ON_UPTIME = float(os.environ.get("ALWAYS_ON_UPTIME", "0.9"))
ALERTS_ENABLED = os.environ.get("ALERTS_ENABLED", "true").lower() == "true"
ALERT_NOTIFY = os.environ.get("ALERT_NOTIFY", "").strip()
NODE_DOWN_MIN = int(os.environ.get("NODE_DOWN_MIN", "10"))
OFFLINE_MIN = int(os.environ.get("OFFLINE_MIN", "30"))
FLAP_THRESHOLD = int(os.environ.get("FLAP_THRESHOLD", "6"))
ALERT_RANDOM_NEW = os.environ.get("ALERT_RANDOM_NEW", "false").lower() == "true"
# MACs whose ping replies are not scored (e.g. managed corporate laptops that drop ICMP)
NO_PING_MACS = config.NO_PING_MACS
START = time.time()

DB = L = HA_URL = HA_TOKEN = None
_tp = defaultdict(list)   # mac -> [(down, up)] since last sample flush
_pw = defaultdict(list)   # mac -> [(avg, max, loss)] since last sample flush
_pend = {}                # mac -> consecutive "offline" observations (debounce)

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT, ts REAL, type TEXT, baseline INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ev_mac_ts ON events(mac, ts);
CREATE TABLE IF NOT EXISTS samples(mac TEXT, ts REAL, rtt REAL, rtt_max REAL, loss REAL, down REAL, up REAL, node TEXT, conn TEXT);
CREATE INDEX IF NOT EXISTS sm_mac_ts ON samples(mac, ts);
CREATE TABLE IF NOT EXISTS hstate(mac TEXT PRIMARY KEY, online INTEGER, since REAL, icmp_ok INTEGER DEFAULT 0,
  icmp_tries INTEGER DEFAULT 0, last_rtt REAL, last_loss REAL, last_ping REAL, alive_ts REAL);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, key TEXT, mac TEXT, kind TEXT,
  level TEXT, title TEXT, message TEXT, sent INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS alert_state(key TEXT PRIMARY KEY, last_ts REAL, active INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS alert_exceptions(id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT, kind TEXT, note TEXT,
  created REAL, expires REAL);
"""


def init(db, lock, ha_url, ha_token):
    global DB, L, HA_URL, HA_TOKEN
    DB, L, HA_URL, HA_TOKEN = db, lock, ha_url, ha_token
    notifiers.init(ha_url, ha_token)
    with L:
        DB.executescript(SCHEMA)
        DB.commit()


def note_throughput(tp):
    for mac, (d, u) in tp.items():
        try:
            _tp[mac].append((float(d or 0), float(u or 0)))
        except (TypeError, ValueError):
            pass


def fmt_dur(sec):
    sec = int(sec or 0)
    if sec < 90:
        return f"{sec}s"
    if sec < 5400:
        return f"{sec // 60}m"
    if sec < 172800:
        return f"{sec // 3600}h {sec % 3600 // 60}m"
    return f"{sec // 86400}d"


def note_alive(macs, now=None):
    if not macs or DB is None:
        return
    ts = now if now is not None else time.time()
    uniq = sorted({m.lower() for m in macs if m})
    if not uniq:
        return
    with L:
        for mac in uniq:
            DB.execute(
                "UPDATE hstate SET alive_ts=CASE WHEN alive_ts IS NULL OR alive_ts<? THEN ? ELSE alive_ts END WHERE mac=?",
                (ts, ts, mac),
            )
            DB.execute(
                "UPDATE devices SET last_seen=CASE WHEN last_seen IS NULL OR last_seen<? THEN ? ELSE last_seen END WHERE mac=?",
                (ts, ts, mac),
            )
        DB.commit()


def note_alive_ips(ips, now=None):
    if not ips or DB is None:
        return
    uniq = sorted({ip for ip in ips if ip})
    if not uniq:
        return
    with L:
        q = ",".join("?" * len(uniq))
        macs = [r["mac"] for r in DB.execute(
            f"SELECT mac FROM devices WHERE ip IN ({q}) AND COALESCE(retired,0)=0", uniq
        )]
    if macs:
        note_alive(macs, now=now)


# ---------------------------------------------------------------- state tracking
def track_state():
    now = time.time()
    with L:
        if DB.execute("SELECT 1 FROM meta WHERE k='baseline'").fetchone() is None:
            return  # wait until both the scan and Deco have reported once
        devs = DB.execute("SELECT mac,kind,in_deco,in_scan,last_deco FROM devices").fetchall()
        hs = {r["mac"]: r for r in DB.execute("SELECT mac,online,since,alive_ts FROM hstate")}
        for d in devs:
            mac = d["mac"]
            h = hs.get(mac)
            alive = bool(h and h["alive_ts"] and now - h["alive_ts"] < 180)
            # Deco is authoritative for Deco nodes; clients are online if seen by Deco, ARP scan, or recent ping
            seen = bool(d["in_deco"]) if d["kind"] == "deco" else bool(d["in_deco"] or d["in_scan"])
            online = 1 if (seen or alive) else 0
            if h is None:
                DB.execute("INSERT INTO hstate(mac,online,since) VALUES(?,?,?)", (mac, online, now))
                DB.execute("INSERT INTO events(mac,ts,type,baseline) VALUES(?,?,?,1)",
                           (mac, now, "online" if online else "offline"))
            elif online != h["online"]:
                if not online:
                    _pend[mac] = _pend.get(mac, 0) + 1
                    if _pend[mac] < 2:
                        continue  # require two consecutive observations before declaring offline
                _pend.pop(mac, None)
                DB.execute("UPDATE hstate SET online=?,since=? WHERE mac=?", (online, now, mac))
                DB.execute("INSERT INTO events(mac,ts,type,baseline) VALUES(?,?,?,0)",
                           (mac, now, "online" if online else "offline"))
            else:
                _pend.pop(mac, None)
        DB.commit()


# ---------------------------------------------------------------- probing
PING_RE = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received")
RTT_RE = re.compile(r"=\s*([\d.]+)/([\d.]+)/([\d.]+)")


def ping_one(ip):
    try:
        # 1. Single wake-up probe (up to 3s) to pull sleepy Wi-Fi radios out of 802.11 PSM/DTIM sleep
        w = subprocess.run(["ping", "-c", "1", "-W", "3", "-q", ip], capture_output=True, text=True, timeout=8)
        wout = w.stdout + w.stderr
        wm = PING_RE.search(wout)
        w_recv = int(wm.group(2)) if wm else 0
        wr = RTT_RE.search(wout)
        w_min = float(wr.group(1)) if (wr and w_recv) else None
        # 2. Fast burst while awake; record min RTT (awake link latency) so brief re-sleep doesn't skew it
        if w_recv > 0:
            p = subprocess.run(["ping", "-c", "3", "-i", "0.1", "-W", "2", "-q", ip], capture_output=True, text=True, timeout=10)
            out = p.stdout + p.stderr
            m = PING_RE.search(out)
            sent, recv = (int(m.group(1)), int(m.group(2))) if m else (3, 0)
            r = RTT_RE.search(out)
            if recv > 0:
                rtt = float(r.group(1)) if r else w_min
                mx = float(r.group(3)) if r else w_min
                return recv, sent, rtt, mx
            return 1, 4, w_min, w_min
        p = subprocess.run(["ping", "-c", "2", "-i", "0.3", "-W", "1", "-q", ip], capture_output=True, text=True, timeout=8)
        out = p.stdout + p.stderr
        m = PING_RE.search(out)
        recv = int(m.group(2)) if m else 0
        r = RTT_RE.search(out)
        rtt = float(r.group(1)) if (r and recv) else None
        mx = float(r.group(3)) if (r and recv) else None
        return recv, 3, rtt, mx
    except Exception:
        return 0, 3, None, None


def ping_cycle(self_ip):
    with L:
        rows = DB.execute("SELECT d.mac,d.ip FROM devices d JOIN hstate h ON h.mac=d.mac "
                          "WHERE h.online=1 AND d.ip IS NOT NULL").fetchall()
    targets = [(r["mac"], r["ip"]) for r in rows if r["ip"] != self_ip]
    with cf.ThreadPoolExecutor(16) as ex:
        res = list(ex.map(lambda t: (t[0],) + ping_one(t[1]), targets))
    now = time.time()
    with L:
        for mac, recv, sent, avg, mx in res:
            loss = 100.0 * (sent - recv) / max(sent, 1)
            _pw[mac].append((avg, mx, loss))
            DB.execute("UPDATE hstate SET last_rtt=?,last_loss=?,last_ping=?,icmp_tries=icmp_tries+1,"
                       "icmp_ok=icmp_ok+?, alive_ts=CASE WHEN ?>0 THEN ? ELSE alive_ts END WHERE mac=?",
                       (avg, loss, now, 1 if recv > 0 else 0, recv, now, mac))
        DB.commit()


def flush_samples():
    now = time.time()
    with L:
        info = {r["mac"]: r for r in DB.execute("SELECT mac,node,conn,in_deco FROM devices")}
        for r in DB.execute("SELECT mac FROM hstate WHERE online=1").fetchall():
            mac = r["mac"]
            w, t = _pw.pop(mac, []), _tp.pop(mac, [])
            avgs = [a for a, _, _ in w if a is not None]
            rtt = statistics.median(avgs) if avgs else None
            mx = max([m for _, m, _ in w if m is not None], default=None)
            loss = sum(x[2] for x in w) / len(w) if w else None
            down = sum(x for x, _ in t) / len(t) if t else None
            up = sum(y for _, y in t) / len(t) if t else None
            i = info.get(mac)
            valid_deco = bool(i and i["in_deco"] and i["conn"] not in (None, "", "undefined"))
            DB.execute("INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?)",
                       (mac, now, rtt, mx, loss, down, up, i["node"] if valid_deco else None, i["conn"] if valid_deco else None))
        _pw.clear()
        _tp.clear()
        DB.commit()


def prune():
    with L:
        DB.execute("DELETE FROM samples WHERE ts<?", (time.time() - 30 * DAY,))
        DB.execute("DELETE FROM events WHERE ts<?", (time.time() - 120 * DAY,))
        DB.execute("DELETE FROM alerts WHERE ts<?", (time.time() - 90 * DAY,))
        DB.commit()


# ---------------------------------------------------------------- metrics + scoring
def attach(rows):
    """Add r['health'] (metrics, score, reasons) to each device row."""
    now = time.time()
    with L:
        ev = DB.execute("SELECT mac,ts,type,baseline FROM events WHERE ts>=? ORDER BY mac,ts", (now - 8 * DAY,)).fetchall()
        first = {r[0]: r[1] for r in DB.execute("SELECT mac,MIN(ts) FROM events GROUP BY mac")}
        prev = {}
        for W in (DAY, 7 * DAY):
            prev[W] = {r[0]: r[1] for r in DB.execute(
                "SELECT e.mac,e.type FROM events e JOIN (SELECT mac,MAX(ts) m FROM events WHERE ts<? GROUP BY mac) x "
                "ON x.mac=e.mac AND x.m=e.ts", (now - W,))}
        hs = {r["mac"]: dict(r) for r in DB.execute("SELECT * FROM hstate")}
        sm_rows = DB.execute("SELECT mac,rtt,rtt_max,loss FROM samples WHERE ts>=?", (now - DAY,)).fetchall()
    _sm_r, _sm_m, _sm_l = defaultdict(list), defaultdict(list), defaultdict(list)
    for r in sm_rows:
        if r["rtt"] is not None:
            _sm_r[r["mac"]].append(r["rtt"])
        if r["rtt_max"] is not None:
            _sm_m[r["mac"]].append(r["rtt_max"])
        if r["loss"] is not None:
            _sm_l[r["mac"]].append(r["loss"])
    sm = {}
    for mac in set(_sm_r) | set(_sm_m) | set(_sm_l):
        rs, ms, ls = _sm_r.get(mac, []), _sm_m.get(mac, []), _sm_l.get(mac, [])
        sm[mac] = (
            statistics.median(rs) if rs else None,
            max(ms) if ms else None,
            sum(ls) / len(ls) if ls else None,
            len(rs),
        )
    EV = defaultdict(list)
    for r in ev:
        EV[r["mac"]].append((r["ts"], r["type"], r["baseline"]))

    def uptime(mac, W):
        f = first.get(mac)
        if f is None:
            return None
        start = now - W
        t0 = max(start, f)
        if now - t0 < 3600:
            return None
        evs = EV.get(mac, [])
        if f < start:
            state, cur = prev[W].get(mac, "offline"), start
        else:
            state, cur = (evs[0][1] if evs else "offline"), f
        up = 0.0
        for ts, typ, _ in evs:
            if ts <= cur:
                continue
            if state == "online":
                up += ts - cur
            cur, state = ts, typ
        if state == "online":
            up += now - cur
        return min(1.0, up / (now - t0))

    for r in rows:
        mac = r["mac"]
        h = hs.get(mac) or {}
        if r.get("kind") != "deco" and not r.get("online"):
            if h.get("online") == 1 or (h.get("alive_ts") and now - h["alive_ts"] < 180):
                r["online"] = True
                if "stale" in (r.get("flags") or []):
                    r["flags"] = [fl for fl in r["flags"] if fl != "stale"]
        f = first.get(mac)
        tracked_days = (now - f) / DAY if f else None
        u24, u7 = uptime(mac, DAY), uptime(mac, 7 * DAY)
        flaps = sum(1 for ts, typ, b in EV.get(mac, []) if typ == "offline" and not b and ts >= now - DAY)
        since = h.get("since")
        offline_for = (now - since) if (since and h.get("online") == 0) else None
        s = sm.get(mac)
        rtt24, rttmax24, loss24, nrtt = (s if s else (None, None, None, 0))
        icmp = (h.get("icmp_ok") or 0) >= 3 and mac not in NO_PING_MACS
        always_on = (not r.get("mobile")) and bool(tracked_days and tracked_days >= ALWAYS_ON_DAYS and u7 is not None and u7 >= ALWAYS_ON_UPTIME)
        m = {"tracked_days": tracked_days, "uptime_24h": u24, "uptime_7d": u7, "flaps_24h": flaps,
             "state_since": since, "offline_for": offline_for, "always_on": always_on, "icmp": icmp,
             "rtt": h.get("last_rtt"), "rtt_24h": rtt24, "rtt_max_24h": rttmax24, "loss_24h": loss24,
             "loss_now": h.get("last_loss")}
        m["score"], m["label"], m["reasons"] = score_row(r, m)
        r["health"] = m
    return rows


def score_row(r, m):
    if m["tracked_days"] is None or m["tracked_days"] * 24 < 1:
        return None, "learning", ["still learning (under 1 hour of history)"]
    if r["kind"] == "deco":
        if not r["in_deco"]:
            return 0, "attention", ["Deco node offline"]
        if (r.get("backhaul") or {}).get("status") == "weak":
            return 60, "watch", ["weak mesh backhaul signal"]
        return 100, "healthy", []
    reasons, s = [], 100
    if not r["online"]:
        if m["always_on"] and m["offline_for"] is not None:
            reasons.append(f"offline for {fmt_dur(m['offline_for'])} (normally always on)")
            return 40, "attention", reasons
        return None, "offline", []
    is_mob = bool(r.get("mobile"))
    fl = m["flaps_24h"]
    if not is_mob:
        if fl >= FLAP_THRESHOLD:
            s -= 30
            reasons.append(f"flapping: dropped {fl} times in 24h")
        elif fl >= 3:
            s -= 15
            reasons.append(f"unstable: dropped {fl} times in 24h")
    if m["always_on"] and m["uptime_7d"] is not None and m["uptime_7d"] < 0.99:
        s -= min(10, round((1 - m["uptime_7d"]) * 100))
        reasons.append(f"7-day uptime {m['uptime_7d'] * 100:.1f}%")
    if m["icmp"]:
        loss = m["loss_24h"]
        if not is_mob and loss is not None:
            if loss >= 20:
                s -= 30
                reasons.append(f"{loss:.0f}% packet loss (24h)")
            elif loss >= 5:
                s -= 15
                reasons.append(f"{loss:.0f}% packet loss (24h)")
            elif loss >= 1:
                s -= 5
                reasons.append(f"{loss:.1f}% packet loss (24h)")
        _ip = r.get("ip") or ""
        _iot_ip = _ip.startswith("10.0.0.") and _ip.rsplit(".", 1)[1].isdigit() and 81 <= int(_ip.rsplit(".", 1)[1]) <= 121
        _iot_v = bool(re.search(r"wyze|tuya|espressif|ecobee|switchbot|shelly|govee|meross|lifx|signify|myq|dreo", r.get("vendor") or "", re.I))
        rtt_warn = 250 if (r.get("network") == "iot" or "2_4" in (r.get("conn") or "").lower() or _iot_ip or _iot_v) else 100
        if m["rtt_24h"] is not None and m["rtt_24h"] > rtt_warn:
            s -= 10
            reasons.append(f"slow responses (median {m['rtt_24h']:.0f} ms)")
        if not is_mob and m["loss_now"] == 100:
            s -= 20
            reasons.append("connected but not answering ping right now")
    s = max(0, s)
    return s, ("healthy" if s >= 85 else "watch" if s >= 60 else "attention"), reasons


# ---------------------------------------------------------------- alerting
def ha_call(path, payload):
    req = urllib.request.Request(HA_URL + path, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + HA_TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.read()


def notify(title, message, tag, level="info"):
    if not ALERTS_ENABLED:
        return False
    return notifiers.send(title, message, tag=tag, level=level)


def fire(key, mac, kind, level, title, message):
    sent = notify(title, message, key, level=level)
    with L:
        DB.execute("INSERT INTO alerts(ts,key,mac,kind,level,title,message,sent) VALUES(?,?,?,?,?,?,?,?)",
                   (time.time(), key, mac, kind, level, title, message, 1 if sent else 0))
        DB.commit()


# ---------------------------------------------------------------- alert exceptions
# An exception mutes one alert kind (or all kinds with '*') for one device (or all devices with '*'),
# optionally until an expiry time. Muted alerts are not sent and are not logged.
EXCEPTION_KINDS = ("*", "offline", "flapping", "new_device", "node_down", "anomaly_latency", "anomaly_traffic",
                   "anomaly_quiet", "anomaly_roaming", "anomaly_band", "anomaly_downgrade",
                   "ntop_blacklist", "ntop_vpn", "ntop_security", "ntop_tcp_loss",
                   "ntop_unreachable", "ntop_errors", "ntop_bandwidth")


def is_excepted(mac, kind):
    if not mac:
        return False
    with L:
        r = DB.execute("SELECT 1 FROM alert_exceptions WHERE (mac=? OR mac='*') AND (kind=? OR kind='*') "
                       "AND (expires IS NULL OR expires>?) LIMIT 1", (mac, kind, time.time())).fetchone()
    return r is not None


def list_exceptions():
    with L:
        DB.execute("DELETE FROM alert_exceptions WHERE expires IS NOT NULL AND expires<=?", (time.time(),))
        DB.commit()
        return [dict(r) for r in DB.execute("SELECT * FROM alert_exceptions ORDER BY id DESC")]


def add_exception(mac, kind, note=None, days=None):
    exp = time.time() + float(days) * DAY if days not in (None, "") else None
    with L:
        cur = DB.execute("SELECT id FROM alert_exceptions WHERE mac=? AND kind=?", (mac, kind)).fetchone()
        if cur:
            DB.execute("UPDATE alert_exceptions SET note=?, expires=?, created=? WHERE id=?", (note, exp, time.time(), cur["id"]))
            eid = cur["id"]
        else:
            eid = DB.execute("INSERT INTO alert_exceptions(mac,kind,note,created,expires) VALUES(?,?,?,?,?)",
                             (mac, kind, note, time.time(), exp)).lastrowid
        DB.commit()
    return eid


def delete_exception(eid):
    with L:
        DB.execute("DELETE FROM alert_exceptions WHERE id=?", (eid,))
        DB.commit()


def rule(key, cond, now, cooldown, mac, kind, level, title, message, rtitle=None, rmessage=None, clear=None, once=False, strict_cooldown=False):
    if is_excepted(mac, kind):
        if not once:  # drop any active state silently (no "back online" notice for a muted alert)
            with L:
                DB.execute("UPDATE alert_state SET active=0 WHERE key=?", (key,))
                DB.commit()
        return
    with L:
        st = DB.execute("SELECT last_ts,active FROM alert_state WHERE key=?", (key,)).fetchone()
    active, last = (bool(st["active"]), st["last_ts"]) if st else (False, 0)
    if cond:
        can_fire = ((not once) and now - last >= cooldown) if strict_cooldown else ((not active) or ((not once) and now - last >= cooldown))
        if can_fire:
            fire(key, mac, kind, level, title, message)
            with L:
                DB.execute("INSERT INTO alert_state(key,last_ts,active) VALUES(?,?,1) "
                           "ON CONFLICT(key) DO UPDATE SET last_ts=excluded.last_ts, active=1", (key, now))
                DB.commit()
    elif active and not once and (clear is None or clear):
        if rtitle:
            fire(key + ":ok", mac, kind, "info", rtitle, rmessage or "")
        with L:
            DB.execute("UPDATE alert_state SET active=0 WHERE key=?", (key,))
            DB.commit()


def alerts_tick(rows):
    now = time.time()
    if now - START < 300:
        return  # startup grace
    for r in rows:
        h = r.get("health") or {}
        mac = r["mac"]
        name = r.get("display") or r.get("vendor") or mac
        who = f"{name} ({r.get('ip') or mac})"
        off = h.get("offline_for") or 0
        if r["kind"] == "deco":
            rule(f"node_down:{mac}", (not r["in_deco"]) and off >= NODE_DOWN_MIN * 60, now, 6 * 3600, mac, "node_down",
                 "critical", "Deco node offline", f"{name} has been offline for {fmt_dur(off)}.",
                 "Deco node back online", f"{name} is back online.")
            continue
        rule(f"offline:{mac}", bool(h.get("always_on")) and (not r["online"]) and off >= OFFLINE_MIN * 60, now, 12 * 3600,
             mac, "offline", "warning", "Always-on device offline", f"{who} has been offline for {fmt_dur(off)}.",
             "Device back online", f"{who} is back online.")
        fl = h.get("flaps_24h", 0)
        rule(f"flap:{mac}", bool(h.get("always_on")) and (not r.get("randomized")) and fl >= FLAP_THRESHOLD, now, 12 * 3600, mac, "flapping", "warning", "Device flapping",
             f"{who} dropped off the network {fl} times in 24h.", clear=(fl < 3), strict_cooldown=True)
        rule(f"new:{mac}", (not r.get("known")) and (ALERT_RANDOM_NEW or not r.get("randomized")) and now - (r.get("first_seen") or now) > 120, now, 0, mac, "new_device",
             "info", "New device on network",
             f"{who}, vendor: {r.get('vendor') or 'unknown'}{', randomized MAC' if r.get('randomized') else ''}.", once=True)


def recent_alerts(n=50):
    with L:
        return [dict(r) for r in DB.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (n,))]


def history(mac):
    now = time.time()
    with L:
        ev = [dict(r) for r in DB.execute("SELECT ts,type,baseline FROM events WHERE mac=? AND ts>=? ORDER BY ts", (mac, now - 7 * DAY))]
        sm = [dict(r) for r in DB.execute("SELECT ts,rtt,rtt_max,loss,down,up,node,conn FROM samples WHERE mac=? AND ts>=? ORDER BY ts",
                                          (mac, now - DAY))]
    return {"events": ev, "samples": sm}


def test_alert():
    svcs = notifiers.configured()
    ok = notify(f"{config.APP_NAME} test", f"Test alert from {config.APP_NAME}.", "netpulse-test")
    return {"sent": ok, "notify_service": ", ".join(svcs) if svcs else None}


# ---------------------------------------------------------------- loops
def _guard(name, fn):
    try:
        fn()
    except Exception as e:
        print(f"[health] {name} error: {e}", flush=True)


def start(rows_fn, self_ip_fn):
    def state_loop():
        while True:
            _guard("track_state", track_state)
            time.sleep(30)

    def ping_loop():
        n = 0
        every = max(1, SAMPLE_EVERY // PING_INTERVAL)
        time.sleep(45)
        while True:
            t0 = time.monotonic()
            _guard("ping_cycle", lambda: ping_cycle(self_ip_fn()))
            n += 1
            if n % every == 0:
                _guard("flush_samples", flush_samples)
            time.sleep(max(1.0, PING_INTERVAL - (time.monotonic() - t0)))

    def alert_loop():
        n = 0
        time.sleep(60)
        while True:
            _guard("alerts_tick", lambda: alerts_tick(rows_fn()))
            n += 1
            if n % 1440 == 0:
                _guard("prune", prune)
            time.sleep(60)

    for f in (state_loop, ping_loop, alert_loop):
        threading.Thread(target=f, daemon=True).start()
