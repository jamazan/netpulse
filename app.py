#!/usr/bin/env python3
"""netinv - LAN device inventory: merges a root ARP sweep with the TP-Link Deco
client list (via Home Assistant) into one table keyed by MAC."""
import os, re, json, time, base64, ssl, sqlite3, subprocess, threading, urllib.request
from collections import Counter
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import importlib.util
import config
import notifiers
import health
import analytics
import ntopng
import pathtrace
import pathmon

HA_URL = os.environ.get("HA_URL", "").rstrip("/")
HA_TOKEN = os.environ.get("HA_TOKEN", "")
IFACE = os.environ.get("SCAN_IFACE", "eth0")
SCAN_INTERVAL = int(os.environ.get("SCAN_INTERVAL", "300"))
DECO_ENABLED = os.environ.get("DECO_ENABLED", "true").lower() in ("1", "true", "yes")
DECO_INTERVAL = int(os.environ.get("DECO_INTERVAL", "60"))
OPNSENSE_URLS = [u.strip().rstrip("/") for u in os.environ.get("OPNSENSE_URL", "").split(",") if u.strip()]
OPNSENSE_KEY = os.environ.get("OPNSENSE_KEY", "")
OPNSENSE_SECRET = os.environ.get("OPNSENSE_SECRET", "")
OPNSENSE_INTERVAL = int(os.environ.get("OPNSENSE_INTERVAL", "60"))
AUTO_RETIRE_DAYS = float(os.environ.get("AUTO_RETIRE_DAYS", "3"))  # Deco node offline this long -> auto-retired (restored when it reports online again)
DB_PATH = os.environ.get("DB_PATH", "/data/inventory.db")
PORT = int(os.environ.get("PORT", "8780"))
HERE = os.path.dirname(os.path.abspath(__file__))

lock = threading.Lock()
db = sqlite3.connect(DB_PATH, check_same_thread=False)
db.row_factory = sqlite3.Row
db.executescript("""
CREATE TABLE IF NOT EXISTS devices(
  mac TEXT PRIMARY KEY, ip TEXT, name TEXT, label TEXT, notes TEXT, vendor TEXT,
  randomized INTEGER DEFAULT 0, kind TEXT DEFAULT 'client', conn TEXT, network TEXT, node TEXT,
  in_deco INTEGER DEFAULT 0, in_scan INTEGER DEFAULT 0, known INTEGER DEFAULT 0,
  first_seen REAL, last_seen REAL, last_deco REAL, last_scan REAL);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS backhaul(mac TEXT, ts REAL, sig24 INTEGER, sig5 INTEGER, wireless INTEGER);
CREATE INDEX IF NOT EXISTS bh_mac_ts ON backhaul(mac, ts);
""")
db.commit()
try:  # retired nodes: hidden on purpose, auto-restored when Deco reports them online again
    db.execute("ALTER TABLE devices ADD COLUMN retired INTEGER DEFAULT 0")
    db.commit()
except sqlite3.OperationalError:
    pass

try:
    db.execute("ALTER TABLE devices ADD COLUMN dhcp_name TEXT")
    db.commit()
except sqlite3.OperationalError:
    pass

try:
    db.execute("ALTER TABLE devices ADD COLUMN mobile INTEGER")
    db.commit()
except sqlite3.OperationalError:
    pass

db.execute("CREATE TABLE IF NOT EXISTS cleared(mac TEXT PRIMARY KEY, ts REAL)")  # MACs the user cleared: skipped while offline, forgotten once they connect again
db.commit()

health.init(db, lock, HA_URL, HA_TOKEN)
analytics.init(db, lock)
ntopng.init_db(db, lock)
pathmon.init(db, lock)

status = {"last_scan": None, "scan_error": None, "last_deco": None, "deco_error": None, "last_opnsense": None, "opnsense_error": None}
dhcp_names = {}               # live MAC -> OPNsense Kea reservation description / hostname
MOBILE_NAME_RE = re.compile(r"(?:iphone|ipad|tablet|watch|laptop|macbook|pixel|galaxy|airpods|kindle|s2[0-9]u|s2[0-9]\b|phone)", re.I)
OUI_VENDORS = config.OUI_VENDORS
MAC_VENDORS = config.MAC_VENDORS
_EXTRA_GET = {}
_EXTRA_POST = {}
bh_now, bh_last = {}, {}      # latest per-node backhaul signal; last time a history sample was stored
BH_SAMPLE_EVERY = 300


def _lvl(v):
    """Deco reports signal level as a string or int; None when missing."""
    try:
        return int(v)
    except (TypeError, ValueError):
        return None

scan_now = threading.Event()


def norm_mac(m):
    h = re.sub(r"[^0-9a-f]", "", m.lower())
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 else None


def is_random(mac):
    return 1 if int(mac[:2], 16) & 2 else 0


def flat(v):
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v) or None
    return v if v is None else str(v)


def clean_ip(v):
    return v if v and re.match(r"^\d+\.\d+\.\d+\.\d+$", str(v)) else None


def self_entry():
    try:
        mac = open(f"/sys/class/net/{IFACE}/address").read().strip()
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", IFACE],
                             capture_output=True, text=True).stdout
        ip = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out).group(1)
        return norm_mac(mac), ip
    except Exception:
        return None, None


LINE = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s*(.*)$")


def maybe_baseline():
    r = db.execute("SELECT v FROM meta WHERE k='baseline'").fetchone()
    if not r and status["last_scan"] and (status["last_deco"] or not has_wifi()):
        db.execute("UPDATE devices SET known=1")
        db.execute("INSERT INTO meta(k,v) VALUES('baseline','1')")
        db.commit()


def do_scan():
    p = subprocess.run(["arp-scan", "-I", IFACE, "-l", "-r", "6", "-t", "400", "-x"],
                       capture_output=True, text=True, timeout=300)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout).strip()[:300])
    found = {}
    for l in p.stdout.splitlines():
        m = LINE.match(l.strip())
        if m:
            ip, mac, vendor = m.groups()
            vendor = re.sub(r"\s*\(DUP:.*$", "", vendor).strip()
            if vendor.startswith("(Unknown"):
                vendor = ""
            mac = norm_mac(mac)
            if mac:
                vendor = MAC_VENDORS.get(mac) or OUI_VENDORS.get(mac[:8]) or ("" if vendor.lower() == "private" else vendor)
                found[mac] = (ip, vendor)
    smac, sip = self_entry()
    if smac:
        found[smac] = (sip, "this host")
    now = time.time()
    with lock:
        for mac, (ip, vendor) in found.items():
            db.execute("""INSERT INTO devices(mac,ip,vendor,randomized,in_scan,first_seen,last_seen,last_scan)
              VALUES(?,?,?,?,1,?,?,?)
              ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip,
                vendor=COALESCE(NULLIF(excluded.vendor,''),vendor), in_scan=1,
                last_seen=excluded.last_seen, last_scan=excluded.last_scan""",
                       (mac, ip, vendor, is_random(mac), now, now, now))
            if ip:
                db.execute("UPDATE devices SET ip=NULL WHERE ip=? AND mac!=? AND in_scan=0 AND in_deco=0", (ip, mac))
        for mac in found:
            db.execute("DELETE FROM cleared WHERE mac=?", (mac,))
        db.execute("UPDATE devices SET in_scan=0 WHERE COALESCE(last_scan,0)<?", (now - int(os.environ.get("SCAN_GRACE", "900")),))  # sleepy Wi-Fi devices miss single ARP sweeps
        db.commit()
        status["last_scan"] = now
        maybe_baseline()


def has_wifi():
    return bool(DECO_ENABLED and HA_URL and HA_TOKEN)


def has_dhcp():
    return bool(OPNSENSE_URLS and OPNSENSE_KEY and OPNSENSE_SECRET)


def features():
    return {
        "wifi": has_wifi(),
        "dhcp": has_dhcp(),
        "ntopng": ntopng.enabled(),
        "pathmon": os.environ.get("PATHMON_ENABLED", "true").lower() == "true",
        "notify": bool(notifiers.configured()),
    }


def do_deco():
    if not has_wifi():
        return
    req = urllib.request.Request(HA_URL + "/api/states", headers={"Authorization": "Bearer " + HA_TOKEN})
    with urllib.request.urlopen(req, timeout=20) as r:
        states = json.load(r)
    now = time.time()
    rows = []
    tp = {}
    bh = {}
    for s in states:
        a = s.get("attributes", {})
        if not s["entity_id"].startswith("device_tracker.") or a.get("device_type") not in ("client", "deco") or not a.get("mac"):
            continue
        mac = norm_mac(a["mac"])
        if not mac:
            continue
        name = a.get("ui_device_name") or a.get("host_name") or a.get("friendly_name") or ""
        rows.append((mac, clean_ip(a.get("ip")), name, a["device_type"], flat(a.get("connection_type")),
                     flat(a.get("interface")), flat(a.get("deco_device")), 1 if s["state"] == "home" else 0))
        if s["state"] == "home":
            tp[mac] = (a.get("down_kilobytes_per_s"), a.get("up_kilobytes_per_s"))
        if a["device_type"] == "deco":
            bh[mac] = {"online": s["state"] == "home", "sig5": _lvl(a.get("signal_band5")), "sig24": _lvl(a.get("signal_band2_4")),
                       "sig6": _lvl(a.get("signal_band6")), "conn": flat(a.get("connection_type")) or "",
                       "wireless": bool(a.get("backhaul_bssid_band5") or a.get("backhaul_bssid_band2_4"))}
    health.note_throughput(tp)
    with lock:
        db.execute("UPDATE devices SET in_deco=0")
        cleared = {r[0] for r in db.execute("SELECT mac FROM cleared")}
        for mac, ip, name, kind, conn, net, node, online in rows:
            if mac in cleared:
                if not online:
                    continue          # cleared by the user and still offline: keep it gone
                db.execute("DELETE FROM cleared WHERE mac=?", (mac,))
            db.execute("""INSERT INTO devices(mac,ip,name,randomized,kind,conn,network,node,in_deco,first_seen,last_seen,last_deco)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
              ON CONFLICT(mac) DO UPDATE SET ip=CASE WHEN in_scan=1 AND ip IS NOT NULL AND ip!='' THEN ip ELSE COALESCE(NULLIF(excluded.ip,''),ip) END,
                name=COALESCE(NULLIF(excluded.name,''),name), kind=excluded.kind,
                conn=CASE WHEN excluded.in_deco=1 AND excluded.conn IS NOT NULL AND excluded.conn NOT IN ('','undefined') THEN excluded.conn ELSE conn END,
                network=CASE WHEN excluded.in_deco=1 AND excluded.network IS NOT NULL AND excluded.network!='' THEN excluded.network ELSE network END,
                node=CASE WHEN excluded.in_deco=1 AND excluded.conn IS NOT NULL AND excluded.conn NOT IN ('','undefined') AND excluded.node IS NOT NULL AND excluded.node!='' THEN excluded.node ELSE node END,
                in_deco=excluded.in_deco,
                retired=CASE WHEN excluded.in_deco=1 THEN 0 ELSE retired END,
                last_seen=CASE WHEN excluded.in_deco=1 THEN excluded.last_seen ELSE last_seen END,
                last_deco=CASE WHEN excluded.in_deco=1 THEN excluded.last_deco ELSE last_deco END""",
                       (mac, ip, name, is_random(mac), kind, conn, net, node, online, now,
                        now if online else None, now if online else None))
        db.execute("UPDATE devices SET retired=1 WHERE kind='deco' AND COALESCE(retired,0)=0 AND in_deco=0 "
                   "AND COALESCE(last_deco,last_seen,first_seen,?) < ?", (now, now - AUTO_RETIRE_DAYS * 86400))
        for mac, b in bh.items():
            if b["online"] and b["wireless"] and now - bh_last.get(mac, 0) >= BH_SAMPLE_EVERY:
                db.execute("INSERT INTO backhaul VALUES(?,?,?,?,?)", (mac, now, b["sig24"], b["sig5"], 1))
                bh_last[mac] = now
        db.execute("DELETE FROM backhaul WHERE ts<?", (now - 90 * 86400,))
        bh_now.clear()
        bh_now.update(bh)
        for mac, ip, _, _, _, _, _, online in rows:
            if online and ip:
                db.execute("UPDATE devices SET ip=NULL WHERE ip=? AND mac!=? AND in_scan=0 AND in_deco=0", (ip, mac))
        db.commit()
        status["last_deco"] = now
        maybe_baseline()


def _opn_get(path):
    auth = "Basic " + base64.b64encode(f"{OPNSENSE_KEY}:{OPNSENSE_SECRET}".encode()).decode()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    last_err = None
    for base_url in OPNSENSE_URLS:
        try:
            req = urllib.request.Request(base_url + path, headers={"Authorization": auth})
            with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
                return json.loads(r.read().decode())
        except Exception as e:
            last_err = e
    raise RuntimeError(f"OPNsense unreachable: {last_err}")


def do_opnsense():
    if not (OPNSENSE_URLS and OPNSENSE_KEY and OPNSENSE_SECRET):
        return
    res_data = _opn_get("/api/kea/dhcpv4/search_reservation?rowCount=-1")
    lease_data = _opn_get("/api/kea/leases4/search?rowCount=-1")
    names = {}      # mac -> preferred display name (reservation desc > reservation hostname > lease hostname)
    vendors = {}    # mac -> mac_info vendor fallback
    for r in res_data.get("rows") or []:
        mac = norm_mac(r.get("hw_address") or "")
        if not mac:
            continue
        nm = (r.get("description") or r.get("hostname") or "").strip().rstrip(".")
        if nm:
            names[mac] = nm
    for l in lease_data.get("rows") or []:
        mac = norm_mac(l.get("hwaddr") or "")
        if not mac:
            continue
        if l.get("state", 0) == 0:
            hn = (l.get("hostname") or "").strip().rstrip(".")
            if hn and mac not in names:
                names[mac] = hn
        v = (l.get("mac_info") or "").strip()
        v = MAC_VENDORS.get(mac) or OUI_VENDORS.get(mac[:8]) or ("" if v.lower() == "private" else v)
        if v and mac not in vendors:
            vendors[mac] = v
    now = time.time()
    with lock:
        dhcp_names.clear()
        dhcp_names.update(names)
        for mac, nm in names.items():
            db.execute("UPDATE devices SET dhcp_name=? WHERE mac=?", (nm, mac))
        for mac, v in vendors.items():
            db.execute("UPDATE devices SET vendor=? WHERE mac=? AND (vendor IS NULL OR vendor='' OR lower(vendor)='private')", (v, mac))
        for oui, v in OUI_VENDORS.items():
            db.execute("UPDATE devices SET vendor=? WHERE mac LIKE ? AND (vendor IS NULL OR vendor='' OR lower(vendor)='private')", (v, oui + ":%"))
        for mac, v in MAC_VENDORS.items():
            db.execute("UPDATE devices SET vendor=? WHERE mac=? AND (vendor IS NULL OR vendor='' OR lower(vendor)='private')", (v, mac))
        db.commit()
        status["last_opnsense"] = now
    try:
        arp_data = _opn_get("/api/diagnostics/interface/getArp")
        arp_rows = arp_data if isinstance(arp_data, list) else (arp_data.get("rows") or [])
        arp_macs = []
        for entry in arp_rows:
            if entry.get("expired") or entry.get("permanent"):
                continue
            mac = norm_mac(entry.get("mac") or "")
            if mac:
                arp_macs.append(mac)
        if arp_macs:
            health.note_alive(arp_macs, now)
    except Exception:
        pass


def loop(fn, key, interval, event=None):
    while True:
        try:
            fn()
            status[key] = None
        except Exception as e:
            status[key] = str(e)[:300]
        if event:
            event.wait(interval)
            event.clear()
        else:
            time.sleep(interval)


CLEAR_TABLES = ("events", "samples", "hstate", "alerts", "backhaul", "anomaly_log")


def clear_candidates(mode):
    out = []
    for d in devices_view():
        if d["kind"] == "deco" or d["online"]:
            continue
        if mode == "random" and not d["randomized"]:
            continue
        out.append({"mac": d["mac"], "name": d.get("name"), "label": d.get("label"), "randomized": bool(d["randomized"]),
                    "last_seen": d.get("last_seen")})
    return out


def ha_ws_call(fn):
    from websockets.sync.client import connect
    url = HA_URL.replace("http", "ws", 1) + "/api/websocket"
    with connect(url, open_timeout=10, close_timeout=5) as ws:
        ws.recv()                                    # auth_required
        ws.send(json.dumps({"type": "auth", "access_token": HA_TOKEN}))
        if json.loads(ws.recv()).get("type") != "auth_ok":
            raise RuntimeError("Home Assistant auth failed")
        n = [0]

        def call(t, **kw):
            n[0] += 1
            ws.send(json.dumps({"id": n[0], "type": t, **kw}))
            while True:
                m = json.loads(ws.recv())
                if m.get("id") == n[0]:
                    return m
        return fn(call)


def ha_remove_trackers(macs, dry=False):
    """Remove the stale Deco device_tracker registry entries for these MACs (HA re-creates one if the client returns)."""
    want = {norm_mac(m) for m in macs}

    def run(call):
        reg = call("config/entity_registry/list")["result"]
        hits = [r["entity_id"] for r in reg
                if r["entity_id"].startswith("device_tracker.") and r.get("platform") == "tplink_deco"
                and norm_mac((r.get("unique_id") or "").replace("-", ":")) in want]
        if not dry:
            for e in hits:
                call("config/entity_registry/remove", entity_id=e)
        return hits
    return ha_ws_call(run)


def do_clear(macs):
    ok = {c["mac"] for c in clear_candidates("offline")}      # re-checked now: never clears anything that is online
    todo = [m for m in (norm_mac(x) for x in macs) if m and m in ok]
    if todo:
        q = ",".join("?" * len(todo))
        with lock:
            snap = [dict(r) for r in db.execute("SELECT * FROM devices WHERE mac IN (" + q + ")", todo)]
            with open("/data/cleared-%s.json" % time.strftime("%Y%m%d-%H%M%S"), "w") as f:
                json.dump(snap, f, indent=1)
            for t in CLEAR_TABLES:
                db.execute("DELETE FROM " + t + " WHERE mac IN (" + q + ")", todo)
            for m in todo:
                db.execute("DELETE FROM alert_state WHERE key LIKE ?", ("%" + m + "%",))
                db.execute("INSERT OR REPLACE INTO cleared(mac,ts) VALUES(?,?)", (m, time.time()))
            db.execute("DELETE FROM devices WHERE mac IN (" + q + ")", todo)
            db.commit()
    ha = {"removed": [], "error": None}
    if todo and has_wifi():
        try:
            ha["removed"] = ha_remove_trackers(todo)
        except Exception as e:
            ha["error"] = str(e)[:200]
    return {"cleared": len(todo), "skipped": len(macs) - len(todo), "ha_removed": len(ha["removed"]), "ha_error": ha["error"]}


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None


def devices_view():
    with lock:
        rows = [dict(r) for r in db.execute("SELECT * FROM devices WHERE COALESCE(retired,0)=0")]
        allnodes = [dict(r) for r in db.execute("SELECT mac,label,name,COALESCE(retired,0) AS retired FROM devices WHERE kind='deco'")]
    now = time.time()
    # HA reports Deco names oddly ('Hallway Deco Hallway', 'Deco_1EC8 Deco Deco ...'): tidy them for display only.
    # A default-style 'Deco_1EC8' is matched to its node by the last 4 hex digits of the MAC (retired nodes included).
    node_disp = {n["mac"].replace(":", "")[-4:].upper(): n["label"] or analytics.tidy_node_name(n["name"]) or "" for n in allnodes}
    ret_sfx = {n["mac"].replace(":", "")[-4:].upper() for n in allnodes if n["retired"]}
    ret_names = {(n["label"] or analytics.tidy_node_name(n["name"]) or "").lower() for n in allnodes if n["retired"]} - {""}
    for r in rows:
        dname = dhcp_names.get(r["mac"]) or r.get("dhcp_name") or ""
        if r["kind"] == "deco":
            r["display"] = r["label"] or dname or analytics.tidy_node_name(r["name"]) or ""
        else:
            r["display"] = r["label"] or dname or r["name"] or ""
        if r.get("node"):
            t = analytics.tidy_node_name(r["node"])
            m = re.match(r"Deco_([0-9A-Fa-f]{4})\b", t)
            if (m and m.group(1).upper() in ret_sfx) or t.lower() in ret_names:
                r["node"] = None      # last node was retired/removed: do not show a ghost node
            else:
                r["node"] = (node_disp.get(m.group(1).upper()) or t) if m else t
    names = Counter(r["display"].lower() for r in rows if r["display"])
    for r in rows:
        online = bool(r["in_deco"] or r["in_scan"])
        r["online"] = online
        f = []
        if r["kind"] == "deco":
            f.append("node")
            if not r["in_deco"]:
                f.append("node_down")
        else:
            if r["in_deco"] and not r["in_scan"]:
                f.append("deco_only")
            if r["in_scan"] and not r["in_deco"]:
                f.append("scan_only")
        if not r["known"]:
            f.append("new")
        if r["randomized"]:
            f.append("random")
        if r["display"] and names[r["display"].lower()] > 1:
            f.append("dupe_name")
        if not online and r["last_seen"] and now - r["last_seen"] > 7 * 86400:
            f.append("stale")
        r["flags"] = f
        if r["kind"] == "deco":
            r["mobile"], r["mobile_source"] = False, "fixed"
        elif r.get("mobile") is not None:
            r["mobile"], r["mobile_source"] = bool(r["mobile"]), "manual"
        elif r["mac"] in config.MOBILE_MACS:
            r["mobile"], r["mobile_source"] = True, "config"
        else:
            txt = " ".join(str(x or "") for x in (r.get("label"), r.get("display"), r.get("name"), r.get("dhcp_name")))
            auto_m = bool(MOBILE_NAME_RE.search(txt))
            r["mobile"], r["mobile_source"] = auto_m, ("auto" if auto_m else "default")
        r["backhaul"] = None
        b = bh_now.get(r["mac"]) if r["kind"] == "deco" else None
        if b and r["in_deco"]:
            if not b["wireless"]:
                r["backhaul"] = {"status": "wired", "wireless": False, "level": None, "sig5": b["sig5"], "sig24": b["sig24"]}
            else:
                lv = max([x for x in (b.get("sig6"), b["sig5"], b["sig24"]) if x is not None], default=0)
                if lv == 0 and "band6" in (b.get("conn") or "").lower():
                    r["backhaul"] = {"status": "6ghz", "wireless": True, "level": None, "sig5": b["sig5"], "sig24": b["sig24"]}
                else:
                    r["backhaul"] = {"status": "strong" if lv >= 3 else "fair" if lv == 2 else "weak", "wireless": True,
                                     "level": lv, "sig5": b["sig5"], "sig24": b["sig24"]}
    health.attach(rows)
    analytics.attach(rows)
    ntopng.attach(rows)
    return rows


def summary():
    rows = devices_view()
    with lock:
        retired = [{"mac": r["mac"], "name": r["label"] or r["name"] or r["mac"]}
                   for r in db.execute("SELECT mac,label,name FROM devices WHERE kind='deco' AND COALESCE(retired,0)=1")]
    cl = [r for r in rows if r["kind"] != "deco"]
    nodes = [r for r in rows if r["kind"] == "deco"]
    return {
        "clients_online": sum(1 for r in cl if r["online"]),
        "deco_clients": sum(1 for r in cl if r["in_deco"]),
        "scan_clients": sum(1 for r in cl if r["in_scan"]),
        "both": sum(1 for r in cl if r["in_deco"] and r["in_scan"]),
        "deco_only": sum(1 for r in rows if "deco_only" in r["flags"]),
        "scan_only": sum(1 for r in rows if "scan_only" in r["flags"]),
        "offline": sum(1 for r in cl if not r["online"]),
        "new": sum(1 for r in rows if "new" in r["flags"]),
        "randomized": sum(1 for r in cl if r["randomized"] and r["online"]),
        "dupe_names": sum(1 for r in rows if "dupe_name" in r["flags"]),
        "retired_nodes": retired,
        "nodes_total": len(nodes),
        "nodes_up": sum(1 for r in nodes if r["in_deco"]),
        "nodes_down": sum(1 for r in nodes if not r["in_deco"]),
        "total_known": len(cl),
        "attention": sum(1 for r in cl if r["health"]["label"] == "attention"),
        "watch": sum(1 for r in cl if r["health"]["label"] == "watch"),
        "healthy": sum(1 for r in cl if r["health"]["label"] == "healthy"),
        "learning": sum(1 for r in cl if r["health"]["label"] == "learning"),
        "sle": analytics.sle(rows),
        "backhaul": [dict(node=r["display"] or r["mac"], **r["backhaul"]) for r in nodes if r.get("backhaul")],
        "anomalies": sum(1 for r in cl if r["health"].get("anomalies")),
        "last_scan": iso(status["last_scan"]), "last_deco": iso(status["last_deco"]),
        "last_opnsense": iso(status["last_opnsense"]), "scan_error": status["scan_error"], "deco_error": status["deco_error"], "opnsense_error": status["opnsense_error"],
        "ntopng_enabled": ntopng.enabled(), "last_ntopng": iso(ntopng.summary()["last_ntopng"]), "ntopng_error": ntopng.summary()["ntopng_error"], "app_health": ntopng.summary()["app_health"],
    }


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = self.path.split("?")[0].rstrip("/") or "/"
        if p == "/":
            self.send(200, open(os.path.join(HERE, "index.html"), "rb").read(), "text/html; charset=utf-8")
        elif p == "/custom.css":
            self.send(200, config.read_custom_css(), "text/css; charset=utf-8")
        elif p == "/api/config":
            self.send(200, config.public_config(features()))
        elif p in _EXTRA_GET:
            self.send(200, _EXTRA_GET[p](self.path))
        elif p == "/api/devices":
            self.send(200, devices_view())
        elif p == "/api/summary":
            self.send(200, summary())
        elif p == "/api/alerts":
            self.send(200, health.recent_alerts())
        elif p == "/api/exceptions":
            self.send(200, health.list_exceptions())
        elif p == "/api/history":
            from urllib.parse import parse_qs, urlparse
            mac = norm_mac((parse_qs(urlparse(self.path).query).get("mac") or [""])[0])
            self.send(200, health.history(mac) if mac else {"error": "mac required"})
        elif p == "/api/sle":
            self.send(200, analytics.sle(devices_view()))
        elif p == "/api/sle/history":
            with lock:
                hist = [dict(r) for r in db.execute("SELECT * FROM sle_log WHERE ts>=? ORDER BY ts", (time.time() - 7 * 86400,))]
            self.send(200, hist)
        elif p == "/api/apps":
            self.send(200, ntopng.overview())
        elif p == "/api/trace":
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            target = (qs.get("target") or qs.get("ip") or [""])[0].strip()
            mode = (qs.get("mode") or ["auto"])[0].strip().lower()
            port = (qs.get("port") or [""])[0].strip() or None
            mp = (qs.get("multipath") or ["1"])[0] not in ("0", "false", "no")
            refresh = (qs.get("refresh") or ["0"])[0] in ("1", "true", "yes")
            self.send(200, pathtrace.trace(target, mode=mode, port=port, multipath=mp, refresh=refresh))
        elif p == "/api/pathmon/targets":
            self.send(200, pathmon.list_targets())
        elif p == "/api/pathmon/history":
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            try:
                tid = int((qs.get("id") or ["0"])[0])
                hrs = int((qs.get("hours") or ["24"])[0])
            except ValueError:
                return self.send(400, {"error": "bad id or hours"})
            self.send(200, pathmon.get_history(tid, hours=hrs))
        elif p == "/api/pathmon/run":
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            try:
                rid = int((qs.get("id") or ["0"])[0])
            except ValueError:
                return self.send(400, {"error": "bad id"})
            self.send(200, pathmon.get_run(rid))
        elif p == "/api/device":
            from urllib.parse import parse_qs, urlparse
            mac = norm_mac((parse_qs(urlparse(self.path).query).get("mac") or [""])[0])
            if not mac:
                self.send(200, {"error": "mac required"})
            else:
                detail = analytics.device_detail(mac, devices_view())
                dev_ip = (detail.get("device") or {}).get("ip")
                if dev_ip and ntopng.enabled():
                    detail["ntop"] = ntopng.device_health(dev_ip)
                self.send(200, detail)
        elif p == "/api/digest":
            self.send(200, {"text": analytics.build_digest(devices_view())})
        elif p == "/healthz":
            self.send(200, {"ok": True})
        else:
            self.send(404, {"error": "not found"})

    def do_POST(self):
        p = self.path.split("?")[0].rstrip("/")
        try:
            n = int(self.headers.get("Content-Length") or 0)
            d = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self.send(400, {"error": "bad json"})
        if p == "/api/mobile":
            mac = norm_mac(d.get("mac", ""))
            if not mac:
                return self.send(400, {"error": "bad mac"})
            val = d.get("mobile")
            db_val = None if val is None else (1 if val else 0)
            with lock:
                db.execute("UPDATE devices SET mobile=? WHERE mac=?", (db_val, mac))
                db.commit()
            self.send(200, {"ok": True})
        elif p == "/api/label":
            mac = norm_mac(d.get("mac", ""))
            if not mac:
                return self.send(400, {"error": "bad mac"})
            with lock:
                db.execute("UPDATE devices SET label=?, notes=? WHERE mac=?",
                           ((d.get("label") or "").strip() or None, (d.get("notes") or "").strip() or None, mac))
                db.commit()
            self.send(200, {"ok": True})
        elif p == "/api/ack":
            with lock:
                if d.get("all"):
                    db.execute("UPDATE devices SET known=1")
                else:
                    db.execute("UPDATE devices SET known=1 WHERE mac=?", (norm_mac(d.get("mac", "")),))
                db.commit()
            self.send(200, {"ok": True})
        elif p == "/api/exceptions/add":
            mac = "*" if d.get("mac") == "*" else norm_mac(d.get("mac", ""))
            kind = d.get("kind", "")
            if not mac or kind not in health.EXCEPTION_KINDS:
                return self.send(400, {"error": "bad mac or kind"})
            try:
                eid = health.add_exception(mac, kind, (d.get("note") or "").strip()[:200] or None, d.get("days"))
            except (TypeError, ValueError):
                return self.send(400, {"error": "bad days"})
            self.send(200, {"ok": True, "id": eid})
        elif p == "/api/exceptions/delete":
            try:
                health.delete_exception(int(d.get("id")))
            except (TypeError, ValueError):
                return self.send(400, {"error": "bad id"})
            self.send(200, {"ok": True})
        elif p == "/api/alerts/test":
            self.send(200, health.test_alert())
        elif p == "/api/digest/send":
            self.send(200, {"text": analytics.send_digest(devices_view())})
        elif p == "/api/retire":
            mac = norm_mac(d.get("mac", ""))
            if not mac:
                return self.send(400, {"error": "bad mac"})
            with lock:
                db.execute("UPDATE devices SET retired=? WHERE mac=? AND kind='deco'", (1 if d.get("retired") else 0, mac))
                db.commit()
            self.send(200, {"ok": True})
        elif p == "/api/clear":
            if d.get("macs") and d.get("ha_check"):
                try:
                    self.send(200, {"ha_matches": ha_remove_trackers(d["macs"], dry=True)})
                except Exception as e:
                    self.send(200, {"error": str(e)[:200]})
            elif d.get("macs"):
                self.send(200, do_clear(d["macs"]))
            else:
                self.send(200, {"candidates": clear_candidates("random" if d.get("mode") == "random" else "offline")})
        elif p == "/api/pathmon/targets/add":
            try:
                res = pathmon.add_target(d.get("name"), d.get("target"), d.get("port", 443))
                self.send(200, res)
            except Exception as e:
                self.send(400, {"error": str(e)})
        elif p == "/api/pathmon/targets/delete":
            try:
                self.send(200, pathmon.delete_target(int(d.get("id"))))
            except Exception as e:
                self.send(400, {"error": str(e)})
        elif p == "/api/pathmon/run_now":
            tid = d.get("id")
            self.send(200, pathmon.trigger_now(int(tid) if tid not in (None, "") else None))
        elif p == "/api/scan":
            scan_now.set()
            self.send(200, {"ok": True})
        elif p in _EXTRA_POST:
            self.send(200, _EXTRA_POST[p](d))
        else:
            self.send(404, {"error": "not found"})


def load_plugins():
    if not os.path.isdir(config.PLUGINS_DIR):
        return
    ctx = {
        "db": db, "lock": lock, "config": config, "devices_view": devices_view,
        "register_get": lambda path, fn: _EXTRA_GET.__setitem__(path, fn),
        "register_post": lambda path, fn: _EXTRA_POST.__setitem__(path, fn),
    }
    for fn in sorted(os.listdir(config.PLUGINS_DIR)):
        if not fn.endswith(".py") or fn.startswith("_"):
            continue
        fp = os.path.join(config.PLUGINS_DIR, fn)
        try:
            spec = importlib.util.spec_from_file_location(f"netpulse_plugin_{fn[:-3]}", fp)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if hasattr(mod, "register"):
                mod.register(ctx)
            print(f"[plugin] loaded {fn}", flush=True)
        except Exception as e:
            print(f"[plugin] failed {fn}: {e}", flush=True)


if __name__ == "__main__":
    if has_dhcp():
        threading.Thread(target=loop, args=(do_opnsense, "opnsense_error", OPNSENSE_INTERVAL), daemon=True).start()
    if has_wifi():
        threading.Thread(target=loop, args=(do_deco, "deco_error", DECO_INTERVAL), daemon=True).start()
    threading.Thread(target=loop, args=(do_scan, "scan_error", SCAN_INTERVAL, scan_now), daemon=True).start()
    health.start(devices_view, lambda: self_entry()[1])
    analytics.start(devices_view)
    if ntopng.enabled():
        ntopng.start(devices_view)
    if features()["pathmon"]:
        pathmon.start()
    load_plugins()
    print(f"{config.APP_NAME} listening on :{PORT} (config={config.CONFIG_PATH or 'env/defaults'}, features={features()})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
