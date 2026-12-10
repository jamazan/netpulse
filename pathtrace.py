"""ThousandEyes-style hop-by-hop & multi-path (ECMP) tracing (mtr + rDNS + Team Cymru ASN) for NetPulse."""
import config
import concurrent.futures
import hashlib
import ipaddress
import json
import socket
import subprocess
import threading
import time

_lock = threading.Lock()
_asn_cache = {}    # ip -> (ts, {asn, org, cc, prefix})
_rdns_cache = {}   # ip -> (ts, hostname)
_trace_cache = {}  # (ip, mode, port, mp) -> (ts, result)

ASN_TTL = 86400
RDNS_TTL = 21600
TRACE_TTL = 60

LOCAL_LABELS = config.KNOWN_HOPS


def _is_private(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_link_local or ip.is_loopback or ip.is_reserved
    except ValueError:
        return True


def resolve_target(target):
    """Accept an IPv4 address or hostname; return (ip_str, display_name) or raise ValueError."""
    t = (target or "").strip()
    if not t:
        raise ValueError("Target hostname or IP is required")
    # Strip scheme/path if user pasted a URL
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0].strip()
    if ":" in t and not t.startswith("["):
        # Allow host:port only if single colon (IPv4/hostname)
        if t.count(":") == 1:
            t = t.split(":", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(t)
        if ip_obj.version != 4:
            raise ValueError("Only IPv4 targets are supported")
        return str(ip_obj), str(ip_obj)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(t, None, socket.AF_INET, socket.SOCK_STREAM)
        if not infos:
            raise ValueError(f"Could not resolve {t}")
        return infos[0][4][0], t
    except Exception as e:
        raise ValueError(f"Could not resolve '{t}': {e}")


def _bulk_asn(ips):
    now = time.time()
    need = []
    out = {}
    with _lock:
        for ip in ips:
            if _is_private(ip):
                continue
            c = _asn_cache.get(ip)
            if c and (now - c[0]) < ASN_TTL:
                out[ip] = c[1]
            elif ip not in need:
                need.append(ip)
    if not need:
        return out
    try:
        payload = "begin\nverbose\n" + "\n".join(need) + "\nend\n"
        with socket.create_connection(("whois.cymru.com", 43), timeout=3.5) as s:
            s.settimeout(3.5)
            s.sendall(payload.encode())
            chunks = []
            while True:
                buf = s.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
        raw = b"".join(chunks).decode(errors="replace")
        parsed = {}
        for line in raw.splitlines():
            if "|" not in line or line.startswith("AS "):
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 7:
                asn_s, ip_s, prefix, cc, _reg, _alloc, org = parts[:7]
                asn = f"AS{asn_s}" if asn_s.isdigit() else ""
                info = {"asn": asn, "org": org, "cc": cc, "prefix": prefix}
                parsed[ip_s] = info
        with _lock:
            for ip in need:
                info = parsed.get(ip, {"asn": "", "org": "", "cc": "", "prefix": ""})
                _asn_cache[ip] = (now, info)
                out[ip] = info
    except Exception:
        pass
    return out


def _rdns_one(ip):
    now = time.time()
    with _lock:
        c = _rdns_cache.get(ip)
        if c and (now - c[0]) < RDNS_TTL:
            return c[1]
    host = ""
    try:
        old_to = socket.getdefaulttimeout()
        socket.setdefaulttimeout(1.0)
        try:
            host = socket.gethostbyaddr(ip)[0]
        finally:
            socket.setdefaulttimeout(old_to)
    except Exception:
        host = ""
    with _lock:
        _rdns_cache[ip] = (now, host)
    return host


def _bulk_rdns(ips):
    uniq = [ip for ip in dict.fromkeys(ips) if ip and ip != "???"]
    out = {}
    if not uniq:
        return out
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(12, len(uniq)))
    futs = {ex.submit(_rdns_one, ip): ip for ip in uniq}
    try:
        for fut in concurrent.futures.as_completed(futs, timeout=2.5):
            ip = futs[fut]
            try:
                out[ip] = fut.result()
            except Exception:
                out[ip] = ""
    except concurrent.futures.TimeoutError:
        pass
    finally:
        ex.shutdown(wait=False)
    return out


def _run_mtr(dst_ip, mode="icmp", port=None, src_port=None, count=3):
    cmd = ["mtr", "--json", "-c", str(count), "-n", "-m", "20", "-i", "0.2", "-G", "1.2"]
    if mode == "tcp":
        cmd += ["--tcp", "-P", str(port or 443)]
        if src_port:
            cmd += ["-L", str(src_port)]
    elif mode == "udp":
        cmd += ["--udp", "-P", str(port or 33434)]
        if src_port:
            cmd += ["-L", str(src_port)]
    cmd.append(dst_ip)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=22)
    if p.returncode != 0 or not p.stdout.strip():
        raise RuntimeError((p.stderr or "mtr failed").strip()[:200])
    data = json.loads(p.stdout)
    hubs = (data.get("report") or {}).get("hubs") or []
    # Trim excessive trailing ??? beyond 2
    while len(hubs) > 2 and hubs[-1].get("host") == "???" and hubs[-2].get("host") == "???" and hubs[-3].get("host") == "???":
        hubs.pop()
    return hubs


def _classify_hop(ip, dst_ip, dst_asn, asn_map, rdns_map, loss, avg, delta):
    if ip == "???":
        return "No reply", "", "", "", "silent", "silent"
    if ip in LOCAL_LABELS:
        label, org = LOCAL_LABELS[ip]
        status = "bad" if loss >= 20 else ("warn" if loss > 0 or (avg or 0) > 25 else "ok")
        return label, "LAN", org, "", "lan", status
    if _is_private(ip):
        label = rdns_map.get(ip) or ip
        status = "bad" if loss >= 20 else ("warn" if loss > 0 or (avg or 0) > 25 else "ok")
        return label, "PRIVATE", "Private Network", "", "lan", status
    ai = asn_map.get(ip) or {}
    asn = ai.get("asn") or ""
    org = ai.get("org") or ""
    cc = ai.get("cc") or ""
    label = rdns_map.get(ip) or ip
    if ip == dst_ip or (dst_asn and asn == dst_asn):
        zone = "dest"
    elif asn == "AS7018":
        zone = "isp"
    else:
        zone = "transit"
    if loss >= 20 or (delta is not None and delta >= 50) or (avg is not None and avg >= 120):
        status = "bad"
    elif loss > 0 or (delta is not None and delta >= 20) or (avg is not None and avg >= 50):
        status = "warn"
    else:
        status = "ok"
    return label, asn, org, cc, zone, status


def trace(target, mode="auto", port=None, multipath=True, refresh=False):
    try:
        dst_ip, target_name = resolve_target(target)
    except ValueError as e:
        return {"error": str(e)}

    ip_obj = ipaddress.ip_address(dst_ip)
    if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified:
        return {"error": "Cannot trace loopback, multicast, or unspecified address"}

    p_int = None
    if port is not None and str(port).strip():
        try:
            pv = int(port)
            if 1 <= pv <= 65535:
                p_int = pv
        except (TypeError, ValueError):
            p_int = None

    req_mode = mode if mode in ("auto", "icmp", "tcp", "udp") else "auto"
    mp = bool(multipath) and (not _is_private(dst_ip)) and (req_mode == "auto")
    ckey = (dst_ip, req_mode, p_int, mp)
    now = time.time()
    if not refresh:
        with _lock:
            c = _trace_cache.get(ckey)
            if c and (now - c[0]) < TRACE_TTL:
                res = dict(c[1])
                res["target"] = target_name
                return res

    t0 = time.time()
    probe_runs = []  # list of (probe_label, hubs)

    if mp:
        # Run 3 parallel diverse-flow probes to discover ECMP load-balanced paths:
        # 1) ICMP, 2) UDP (port 33434, src 51001), 3) TCP (target port or 443, src 51002)
        tcp_p = p_int or 443
        specs = [
            ("icmp", "icmp", None, None, 3),
            ("udp", "udp", 33434, 51001, 2),
            (f"tcp:{tcp_p}", "tcp", tcp_p, 51002, 2),
        ]
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            futs = {ex.submit(_run_mtr, dst_ip, m, pt, sp, cnt): lbl for (lbl, m, pt, sp, cnt) in specs}
            for fut in concurrent.futures.as_completed(futs):
                lbl = futs[fut]
                try:
                    hubs = fut.result()
                    if hubs:
                        probe_runs.append((lbl, hubs))
                except Exception:
                    pass
        if not probe_runs:
            return {"error": "All path probes failed"}
        used_mode = "ecmp (" + "+".join(lbl for lbl, _ in probe_runs) + ")"
    else:
        single_mode = "icmp" if req_mode == "auto" else req_mode
        try:
            hubs = _run_mtr(dst_ip, mode=single_mode, port=p_int if single_mode != "icmp" else None, count=3)
            probe_runs.append((single_mode, hubs))
        except Exception as e:
            return {"error": str(e)}
        used_mode = f"{single_mode}:{p_int}" if single_mode in ("tcp", "udp") and p_int else single_mode

    # Pick the primary linear path (prefer one that reached dst_ip with most responding hops)
    def _run_score(item):
        lbl, hubs = item
        rch = any(h.get("host") == dst_ip for h in hubs)
        resp = sum(1 for h in hubs if h.get("host") != "???")
        return (1 if rch else 0, 1 if lbl == "icmp" else 0, resp)

    probe_runs.sort(key=_run_score, reverse=True)
    primary_lbl, primary_hubs = probe_runs[0]
    reached = any(any(h.get("host") == dst_ip for h in hubs) for _, hubs in probe_runs)

    # Collect all unique IPs across all probes for 1 bulk ASN + parallel rDNS lookup
    all_ips = set([dst_ip])
    for _, hubs in probe_runs:
        for h in hubs:
            hip = h.get("host")
            if hip and hip != "???":
                all_ips.add(hip)
    asn_map = _bulk_asn(list(all_ips))
    rdns_map = _bulk_rdns(list(all_ips))
    dst_asn = (asn_map.get(dst_ip) or {}).get("asn") or ""

    # Build Multi-Path ECMP Graph: nodes keyed by (ttl, ip) + directed edges (prev_key -> next_key)
    # Collapse duplicate silent nodes at the same TTL into one (ttl, "???"), and omit silent node if a real router responded at that TTL!
    real_ttls = set()
    for _, hubs in probe_runs:
        for h in hubs:
            if h.get("host") and h.get("host") != "???":
                real_ttls.add(int(h.get("count") or 0))

    # Cap max TTL at the earliest TTL where dst_ip is reached (avoid trailing noise past target)
    dest_ttls = [int(h.get("count") or 0) for _, hubs in probe_runs for h in hubs if h.get("host") == dst_ip]
    max_ttl = min(dest_ttls) if dest_ttls else max(int(h.get("count") or 0) for _, hubs in probe_runs for h in hubs)

    node_agg = {}   # (ttl, ip) -> {avgs, mins, maxs, stdevs, losses, probes}
    edge_agg = {}   # (src_id, dst_id) -> {probes, count}

    for lbl, hubs in probe_runs:
        prev_id = "0:SRC"
        for h in hubs:
            ttl = int(h.get("count") or 0)
            if ttl <= 0 or ttl > max_ttl:
                continue
            hip = h.get("host") or "???"
            if hip == "???" and ttl in real_ttls:
                # Another probe got a real reply at this TTL — skip silent placeholder
                continue
            nid = f"{ttl}:{hip}"
            ent = node_agg.setdefault((ttl, hip), {"id": nid, "ttl": ttl, "ip": hip, "avgs": [], "mins": [], "maxs": [], "stdevs": [], "losses": [], "probes": []})
            if lbl not in ent["probes"]:
                ent["probes"].append(lbl)
            if hip != "???":
                ent["avgs"].append(float(h.get("Avg") or 0.0))
                ent["mins"].append(float(h.get("Best") or 0.0))
                ent["maxs"].append(float(h.get("Wrst") or 0.0))
                ent["stdevs"].append(float(h.get("StDev") or 0.0))
                ent["losses"].append(float(h.get("Loss%") or 0.0))
            else:
                ent["losses"].append(100.0)
            ekey = (prev_id, nid)
            ee = edge_agg.setdefault(ekey, {"from": prev_id, "to": nid, "probes": [], "weight": 0})
            if lbl not in ee["probes"]:
                ee["probes"].append(lbl)
                ee["weight"] += 1
            prev_id = nid
            if hip == dst_ip:
                break

    # Compute per-TTL min avg_ms to calculate hop deltas accurately
    ttl_base_ms = {}
    for (ttl, hip), ent in node_agg.items():
        if ent["avgs"]:
            a = sum(ent["avgs"]) / len(ent["avgs"])
            if ttl not in ttl_base_ms or a < ttl_base_ms[ttl]:
                ttl_base_ms[ttl] = a

    graph_nodes = []
    asns_seen = []
    ecmp_ttls = 0
    by_ttl = {}
    for (ttl, hip), ent in sorted(node_agg.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        by_ttl.setdefault(ttl, []).append(ent)
    for ttl, ents in sorted(by_ttl.items()):
        real_ents = [e for e in ents if e["ip"] != "???"]
        if len(real_ents) > 1:
            ecmp_ttls += 1
        # Previous responding TTL latency
        prev_ms = 0.0
        for pt in range(ttl - 1, 0, -1):
            if pt in ttl_base_ms:
                prev_ms = ttl_base_ms[pt]
                break
        for idx, ent in enumerate(ents):
            hip = ent["ip"]
            silent = (hip == "???")
            avg = None if silent else round(sum(ent["avgs"]) / len(ent["avgs"]), 2)
            mn = None if silent else round(min(ent["mins"]), 2)
            mx = None if silent else round(max(ent["maxs"]), 2)
            sd = None if silent else round(sum(ent["stdevs"]) / len(ent["stdevs"]), 2)
            loss = round(sum(ent["losses"]) / len(ent["losses"]), 1) if ent["losses"] else 0.0
            delta = None if avg is None else round(max(0.0, avg - prev_ms), 2)
            label, asn, org, cc, zone, status = _classify_hop(hip, dst_ip, dst_asn, asn_map, rdns_map, loss, avg, delta)
            if asn and asn not in ("LAN", "PRIVATE") and asn not in asns_seen:
                asns_seen.append(asn)
            graph_nodes.append({
                "id": ent["id"],
                "hop": ttl,
                "lane": idx,
                "lanes_at_hop": len(ents),
                "ip": hip,
                "host": label,
                "silent": silent,
                "asn": asn,
                "org": org,
                "cc": cc,
                "zone": zone,
                "loss_pct": loss,
                "avg_ms": avg,
                "min_ms": mn,
                "max_ms": mx,
                "stdev_ms": sd,
                "delta_ms": delta,
                "status": status,
                "is_dest": (hip == dst_ip),
                "probes": ent["probes"],
            })

    # Attach delta_ms onto edges
    node_by_id = {n["id"]: n for n in graph_nodes}
    graph_edges = []
    for ee in edge_agg.values():
        sn = node_by_id.get(ee["from"])
        tn = node_by_id.get(ee["to"])
        d_ms = None
        if tn and tn["avg_ms"] is not None:
            s_ms = (sn["avg_ms"] if (sn and sn["avg_ms"] is not None) else 0.0)
            d_ms = round(max(0.0, tn["avg_ms"] - s_ms), 1)
        graph_edges.append({
            "from": ee["from"],
            "to": ee["to"],
            "weight": ee["weight"],
            "probes": ee["probes"],
            "delta_ms": d_ms,
            "status": tn["status"] if tn else "ok",
        })

    # Also build linear hops list (sorted by hop, lane) for the hop metrics table
    hops = graph_nodes
    responding = [n for n in graph_nodes if not n["silent"]]
    dest_nodes = [n for n in responding if n["is_dest"]]
    e2e_node = dest_nodes[0] if dest_nodes else (responding[-1] if responding else None)
    e2e_avg = e2e_node["avg_ms"] if e2e_node else None
    e2e_loss = e2e_node["loss_pct"] if e2e_node else None

    # Path fingerprint (ordered set of responding (ttl, ip) pairs) for route-change detection
    sig_str = "|".join(f"{n['hop']}:{n['ip']}" for n in responding)
    path_hash = hashlib.sha1(sig_str.encode()).hexdigest()[:12]

    result = {
        "target": target_name,
        "dst_ip": dst_ip,
        "dst_host": rdns_map.get(dst_ip) or target_name or dst_ip,
        "dst_asn": dst_asn,
        "dst_org": (asn_map.get(dst_ip) or {}).get("org") or "",
        "mode": used_mode,
        "port": p_int,
        "multipath": mp,
        "ecmp_hops": ecmp_ttls,
        "reached": reached,
        "hop_count": max_ttl,
        "e2e_avg_ms": e2e_avg,
        "e2e_loss_pct": e2e_loss,
        "asns": asns_seen,
        "path_hash": path_hash,
        "hops": hops,
        "nodes": graph_nodes,
        "edges": graph_edges,
        "elapsed_s": round(time.time() - t0, 2),
        "ts": now,
    }
    with _lock:
        _trace_cache[ckey] = (now, result)
    return result
