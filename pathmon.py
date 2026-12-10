"""Continuous ThousandEyes-style scheduled path monitoring agent backed by SQLite."""
import concurrent.futures
import json
import os
import threading
import time
import config
import pathtrace

PATHMON_INTERVAL = int(os.environ.get("PATHMON_INTERVAL", "300"))  # 5 minutes
PATHMON_RETAIN_DAYS = int(os.environ.get("PATHMON_RETAIN_DAYS", "7"))

DEFAULT_TARGETS = config.PATHMON_DEFAULT_TARGETS

_db = None
_lock = None
_run_event = threading.Event()


def init(db, lock):
    global _db, _lock
    _db = db
    _lock = lock
    with _lock:
        _db.executescript("""
            CREATE TABLE IF NOT EXISTS path_targets(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                target TEXT NOT NULL UNIQUE,
                port INTEGER DEFAULT 443,
                enabled INTEGER DEFAULT 1,
                created REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS path_runs(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_id INTEGER NOT NULL,
                ts REAL NOT NULL,
                dst_ip TEXT,
                reached INTEGER DEFAULT 0,
                hop_count INTEGER DEFAULT 0,
                ecmp_hops INTEGER DEFAULT 0,
                e2e_avg_ms REAL,
                e2e_loss_pct REAL,
                path_hash TEXT,
                path_changed INTEGER DEFAULT 0,
                asns TEXT,
                graph_json TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_path_runs_tid_ts ON path_runs(target_id, ts);
        """)
        cnt = _db.execute("SELECT COUNT(*) FROM path_targets").fetchone()[0]
        if cnt == 0:
            now = time.time()
            _db.executemany(
                "INSERT OR IGNORE INTO path_targets(name, target, port, enabled, created) VALUES(?,?,?,1,?)",
                [(n, t, p, now) for n, t, p in DEFAULT_TARGETS],
            )
        _db.commit()


def _probe_target(row):
    tid, name, target, port = row["id"], row["name"], row["target"], row["port"]
    res = pathtrace.trace(target, mode="auto", port=port or 443, multipath=True, refresh=True)
    if res.get("error"):
        return
    now = res.get("ts") or time.time()
    ph = res.get("path_hash") or ""
    with _lock:
        prev = _db.execute(
            "SELECT path_hash FROM path_runs WHERE target_id=? ORDER BY ts DESC LIMIT 1",
            (tid,),
        ).fetchone()
        changed = 1 if (prev and prev["path_hash"] and ph and prev["path_hash"] != ph) else 0
        _db.execute(
            """INSERT INTO path_runs(target_id, ts, dst_ip, reached, hop_count, ecmp_hops, e2e_avg_ms, e2e_loss_pct, path_hash, path_changed, asns, graph_json)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                tid,
                now,
                res.get("dst_ip"),
                1 if res.get("reached") else 0,
                int(res.get("hop_count") or 0),
                int(res.get("ecmp_hops") or 0),
                res.get("e2e_avg_ms"),
                res.get("e2e_loss_pct"),
                ph,
                changed,
                json.dumps(res.get("asns") or []),
                json.dumps(res),
            ),
        )
        _db.commit()


def run_cycle(only_id=None):
    if _db is None or _lock is None:
        return
    with _lock:
        if only_id is not None:
            rows = [dict(r) for r in _db.execute("SELECT * FROM path_targets WHERE id=? AND enabled=1", (only_id,))]
        else:
            rows = [dict(r) for r in _db.execute("SELECT * FROM path_targets WHERE enabled=1 ORDER BY id")]
    if not rows:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        list(ex.map(_probe_target, rows))
    # Prune runs older than retention window
    with _lock:
        _db.execute("DELETE FROM path_runs WHERE ts < ?", (time.time() - PATHMON_RETAIN_DAYS * 86400,))
        _db.commit()


def list_targets():
    if _db is None or _lock is None:
        return []
    now = time.time()
    since_24h = now - 86400
    out = []
    with _lock:
        trows = [dict(r) for r in _db.execute("SELECT * FROM path_targets ORDER BY id")]
        for t in trows:
            tid = t["id"]
            last = _db.execute(
                "SELECT id, ts, dst_ip, reached, hop_count, ecmp_hops, e2e_avg_ms, e2e_loss_pct, path_hash, path_changed, asns FROM path_runs WHERE target_id=? ORDER BY ts DESC LIMIT 1",
                (tid,),
            ).fetchone()
            ch24 = _db.execute(
                "SELECT SUM(path_changed), AVG(e2e_avg_ms), AVG(e2e_loss_pct), COUNT(*) FROM path_runs WHERE target_id=? AND ts>=?",
                (tid, since_24h),
            ).fetchone()
            item = {
                "id": tid,
                "name": t["name"],
                "target": t["target"],
                "port": t["port"],
                "enabled": bool(t["enabled"]),
                "changes_24h": int(ch24[0] or 0) if ch24 else 0,
                "avg_24h_ms": round(float(ch24[1]), 1) if (ch24 and ch24[1] is not None) else None,
                "loss_24h_pct": round(float(ch24[2]), 1) if (ch24 and ch24[2] is not None) else None,
                "runs_24h": int(ch24[3] or 0) if ch24 else 0,
                "last": None,
            }
            if last:
                item["last"] = {
                    "run_id": last["id"],
                    "ts": last["ts"],
                    "dst_ip": last["dst_ip"],
                    "reached": bool(last["reached"]),
                    "hop_count": last["hop_count"],
                    "ecmp_hops": last["ecmp_hops"],
                    "e2e_avg_ms": last["e2e_avg_ms"],
                    "e2e_loss_pct": last["e2e_loss_pct"],
                    "path_hash": last["path_hash"],
                    "path_changed": bool(last["path_changed"]),
                    "asns": json.loads(last["asns"] or "[]"),
                }
            out.append(item)
    return out


def add_target(name, target, port=443):
    ip, clean_t = pathtrace.resolve_target(target)
    nm = (name or "").strip() or clean_t
    try:
        pt = int(port or 443)
        if not (1 <= pt <= 65535):
            pt = 443
    except (TypeError, ValueError):
        pt = 443
    with _lock:
        cur = _db.execute(
            "INSERT OR IGNORE INTO path_targets(name, target, port, enabled, created) VALUES(?,?,?,1,?)",
            (nm[:60], clean_t, pt, time.time()),
        )
        _db.commit()
        row = _db.execute("SELECT id FROM path_targets WHERE target=?", (clean_t,)).fetchone()
        tid = row["id"] if row else cur.lastrowid
    threading.Thread(target=run_cycle, args=(tid,), daemon=True).start()
    return {"ok": True, "id": tid, "name": nm[:60], "target": clean_t, "ip": ip, "port": pt}


def delete_target(tid):
    with _lock:
        _db.execute("DELETE FROM path_runs WHERE target_id=?", (tid,))
        _db.execute("DELETE FROM path_targets WHERE id=?", (tid,))
        _db.commit()
    return {"ok": True}


def get_history(tid, hours=24):
    if _db is None or _lock is None:
        return {"error": "not initialized"}
    since = time.time() - max(1, min(168, int(hours or 24))) * 3600
    with _lock:
        t = _db.execute("SELECT * FROM path_targets WHERE id=?", (tid,)).fetchone()
        if not t:
            return {"error": "target not found"}
        runs = [
            dict(r)
            for r in _db.execute(
                "SELECT id, ts, dst_ip, reached, hop_count, ecmp_hops, e2e_avg_ms, e2e_loss_pct, path_hash, path_changed FROM path_runs WHERE target_id=? AND ts>=? ORDER BY ts ASC",
                (tid, since),
            )
        ]
        latest = _db.execute(
            "SELECT id, graph_json FROM path_runs WHERE target_id=? ORDER BY ts DESC LIMIT 1",
            (tid,),
        ).fetchone()
    return {
        "target": dict(t),
        "runs": runs,
        "latest_run_id": latest["id"] if latest else None,
        "latest_graph": json.loads(latest["graph_json"]) if (latest and latest["graph_json"]) else None,
    }


def get_run(run_id):
    if _db is None or _lock is None:
        return {"error": "not initialized"}
    with _lock:
        r = _db.execute("SELECT id, target_id, ts, path_changed, graph_json FROM path_runs WHERE id=?", (run_id,)).fetchone()
    if not r:
        return {"error": "run not found"}
    g = json.loads(r["graph_json"]) if r["graph_json"] else {}
    g["run_id"] = r["id"]
    g["path_changed"] = bool(r["path_changed"])
    return g


def trigger_now(tid=None):
    if tid is not None:
        threading.Thread(target=run_cycle, args=(tid,), daemon=True).start()
    else:
        _run_event.set()
    return {"ok": True}


def start():
    def _loop():
        # Brief 10s stagger on boot so ARP/ntopng initialize first
        _run_event.wait(10)
        while True:
            _run_event.clear()
            try:
                run_cycle()
            except Exception as e:
                print(f"pathmon error: {e}", flush=True)
            _run_event.wait(PATHMON_INTERVAL)

    threading.Thread(target=_loop, daemon=True).start()
