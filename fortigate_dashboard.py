#!/usr/bin/env python3
"""FortiGate 60F Dashboard v2.2 – Flask proxy + SQLite history + hover tooltips"""

import os, json, time, threading, sqlite3, socket, re, logging
from datetime import datetime, timedelta
from collections import defaultdict
import requests, urllib3
from flask import Flask, jsonify, request

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

# ── Config ─────────────────────────────────────────────────────────────────────
FORTIGATE_HOST  = os.getenv("FORTIGATE_HOST", "").strip() or "192.168.1.1"
API_TOKEN       = os.getenv("FORTIGATE_API_TOKEN", "").strip()
VERIFY_SSL      = os.getenv("FORTIGATE_VERIFY_SSL", "false").lower() == "true"
REFRESH_SECONDS = int(os.getenv("REFRESH_SECONDS", "5"))
RETENTION_DAYS  = int(os.getenv("RETENTION_DAYS", "365"))
# Fine-grained per-event detail (security_events) is the bulk of DB growth, so keep it
# for a shorter window than the long-term series/rollup. The week/month/year threat
# *summary* comes from the security_daily rollup (full RETENTION_DAYS), so trimming the
# detail only shortens how far back per-IP threat drill-down reaches — not the totals.
DETAIL_RETENTION_DAYS = min(int(os.getenv("DETAIL_RETENTION_DAYS", "90")), RETENTION_DAYS)
DB_PATH         = os.getenv("DB_PATH", "/app/data/fortigate.db")

if not API_TOKEN:
    log.error("FORTIGATE_API_TOKEN is not set — see .env.example")
    raise SystemExit(1)

# MikroTik (optional — leave MIKROTIK_PASS empty to disable)
MIKROTIK_HOST = os.getenv("MIKROTIK_HOST", "").strip()
MIKROTIK_USER = os.getenv("MIKROTIK_USER", "").strip()
MIKROTIK_PASS = os.getenv("MIKROTIK_PASS", "").strip()
MIKROTIK_VERIFY_SSL = os.getenv("MIKROTIK_VERIFY_SSL", "false").lower() == "true"
MIKROTIK_ENABLED = bool(MIKROTIK_HOST and MIKROTIK_USER and MIKROTIK_PASS)

HEADERS = {"Authorization": f"Bearer {API_TOKEN}"}
app = Flask(__name__)

cache = {
    "system": {}, "interfaces": [], "sessions": 0,
    "webfilter": [], "bandwidth": {"tx": 0.0, "rx": 0.0},
    "error": None, "last_update": None,
}

_bw_buf   = []
_sys_buf  = []
_last_min = None
_dns_cache  = {}
_dns_failed = set()
_prev_iface = {}   # {iface_name: {"tx": bytes, "rx": bytes, "ts": float}}

# ── Device Detection ───────────────────────────────────────────────────────────
UA_RULES = [
    (r"playstation",           "🎮 PlayStation"),
    (r"xbox",                  "🎮 Xbox"),
    (r"tizen",                 "📺 Samsung TV"),
    (r"webos",                 "📺 LG TV"),
    (r"viera",                 "📺 Panasonic TV"),
    (r"roku",                  "📺 Roku"),
    (r"appletv|apple tv",      "📺 Apple TV"),
    (r"ipad",                  "📱 iPad"),
    (r"iphone",                "📱 iPhone"),
    (r"dalvik",                "📱 Android"),
    (r"cfnetwork",             "🍎 Apple Device"),
    (r"windows phone",         "📱 Windows Phone"),
    (r"windows nt",            "💻 Windows"),
    (r"macintosh|mac os x",    "💻 Mac"),
    (r"android",               "📱 Android"),
    (r"linux",                 "🐧 Linux"),
]

SITE_RULES = [
    (["tizen.org","samsungsds.com","samsungcloudsolution.com","samsungelectronics.com"], "📺 Samsung TV"),
    (["lgtvsdp.com","lge.com","lgappstv.com"],                  "📺 LG TV"),
    (["xboxlive.com","xbox.com"],                               "🎮 Xbox"),
    (["playstation.net","playstation.com"],                     "🎮 PlayStation"),
    (["appletv.apple.com"],                                     "📺 Apple TV"),
    (["roku.com","rokutime.com"],                               "📺 Roku"),
    (["roonlabs.com","roonlabs.net"],                           "🎵 Roon Music"),
    (["trendmicro.com","trendmicro.co.jp"],                     "🛡️ Trend Micro"),
    (["windowsupdate.com","update.microsoft.com","download.windowsupdate.com"], "💻 Windows"),
    (["ocsp.sectigo.com","ocsp.digicert.com","ocsp.comodoca.com",
       "crl.sectigo.com","crl.digicert.com","ocsp.globalsign.com",
       "ocsp.pki.goog","ocsp.apple.com","crl.apple.com","ocsp.verisign.com"], "🔒 Cert Validator"),
    (["apple.com","icloud.com","mzstatic.com","akadns.net"],    "🍎 Apple Device"),
    (["googleapis.com","gstatic.com","googleusercontent.com","android.com","gvt1.com"], "📱 Android"),
    (["netflix.com","nflxvideo.net","nflximg.net"],             "📺 Netflix Device"),
    (["spotify.com","scdn.co","spotifycdn.com"],                "🎵 Spotify Client"),
    (["synology.com","synologyc2.com"],                         "🖥️ Synology NAS"),
    (["qnap.com"],                                              "🖥️ QNAP NAS"),
    (["ubnt.com","ui.com","ubiquiti.com"],                      "🌐 Ubiquiti"),
    (["hikvision.com","hik-connect.com"],                       "📷 Hikvision"),
    (["dahuasecurity.com"],                                     "📷 Dahua Camera"),
    (["ntp.org","pool.ntp.org","time.windows.com","time.apple.com","time.google.com"], "⏰ NTP Client"),
    (["printer.hp.com","hpconnected.com"],                      "🖨️ HP Printer"),
    (["epson.com","epsonconnect.com"],                          "🖨️ Epson Printer"),
    (["canon.com","usa.canon.com"],                             "🖨️ Canon Printer"),
    (["philips-hue.com","meethue.com"],                         "💡 Philips Hue"),
    (["tuya.com","tuyaeu.com","tuyaus.com"],                    "🏠 Smart Home"),
    (["alexa.amazon.com"],                                      "🔊 Amazon Echo"),
    (["chromecast.google.com","cast.google.com"],               "📺 Chromecast"),
]

def detect_device_ua(ua):
    if not ua: return ""
    ua_l = ua.lower()
    for pat, label in UA_RULES:
        if re.search(pat, ua_l): return label
    return ""

def detect_device_sites(sites_visited):
    visited = set(sites_visited)
    for domains, label in SITE_RULES:
        for d in domains:
            for v in visited:
                if v == d or v.endswith("." + d) or d.endswith("." + v):
                    return label
    return None

def detect_device(ua, sites=None):
    if sites:
        r = detect_device_sites(sites)
        if r: return r
    return detect_device_ua(ua)

def resolve_dns(ip):
    if ip in _dns_cache: return _dns_cache[ip]
    if ip in _dns_failed: return ""
    try:
        h = socket.gethostbyaddr(ip)[0]
        if h and h != ip:
            _dns_cache[ip] = h
            log.info(f"DNS {ip} → {h}")
            return h
    except Exception:
        pass
    _dns_failed.add(ip)
    return ""

# ── Database ───────────────────────────────────────────────────────────────────
def db_connect():
    """Open a SQLite connection with a 30s busy-timeout so concurrent reads/writes
    wait for the lock instead of failing immediately with 'database is locked'."""
    return sqlite3.connect(DB_PATH, timeout=30)

def init_db():
    conn = db_connect()
    conn.execute("PRAGMA journal_mode=WAL")    # readers no longer block the writer
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS bandwidth_history(ts INTEGER PRIMARY KEY, tx REAL, rx REAL);
        CREATE TABLE IF NOT EXISTS system_stats(ts INTEGER PRIMARY KEY, cpu REAL, memory REAL, sessions INTEGER);
        CREATE TABLE IF NOT EXISTS web_activity(
            day TEXT, srcip TEXT, site_host TEXT,
            dhcp_name TEXT, device_type TEXT, category TEXT,
            cnt INTEGER DEFAULT 0, last_seen TEXT,
            PRIMARY KEY(day, srcip, site_host));
        CREATE TABLE IF NOT EXISTS ip_info(
            ip TEXT PRIMARY KEY, dhcp_name TEXT, device_type TEXT, last_ua TEXT, last_seen TEXT);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE INDEX IF NOT EXISTS idx_bw_ts ON bandwidth_history(ts);
        CREATE INDEX IF NOT EXISTS idx_ss_ts ON system_stats(ts);
        CREATE INDEX IF NOT EXISTS idx_wa_day ON web_activity(day);
        CREATE INDEX IF NOT EXISTS idx_wa_ip ON web_activity(srcip);
        CREATE TABLE IF NOT EXISTS security_events(
            day TEXT, srcip TEXT, log_type TEXT, threat TEXT,
            severity TEXT, action TEXT, category TEXT, dst_host TEXT,
            cnt INTEGER DEFAULT 0, last_seen TEXT,
            PRIMARY KEY(day, srcip, log_type, threat, dst_host));
        CREATE INDEX IF NOT EXISTS idx_se_day ON security_events(day);
        CREATE INDEX IF NOT EXISTS idx_se_ip  ON security_events(srcip);
        CREATE INDEX IF NOT EXISTS idx_se_sev ON security_events(severity);
        -- (#1) covering partial indexes. ~99.8% of security_events is app-ctrl "monitor"
        -- (application usage); threats are the tiny remainder. A covering index per subset
        -- lets each history query stream its GROUP BY straight from the index (no full-table
        -- scan, no temp b-tree). Supersedes the earlier broad (day,*) composites.
        DROP INDEX IF EXISTS idx_se_day_sev;
        DROP INDEX IF EXISTS idx_se_day_ip;
        CREATE INDEX IF NOT EXISTS idx_se_appmon ON security_events(srcip, threat, day, cnt, last_seen, category)
            WHERE log_type='app-ctrl' AND action!='block';
        CREATE INDEX IF NOT EXISTS idx_se_threat ON security_events(srcip, log_type, threat, day, severity, action, category, dst_host, cnt, last_seen)
            WHERE NOT (log_type='app-ctrl' AND action!='block');
        -- (#2) daily threat rollup: (day, severity, log_type) -> total. Lets the
        -- week/month/year summary read ~hundreds of rows instead of millions, and it
        -- survives detail pruning so year-scale totals stay correct.
        CREATE TABLE IF NOT EXISTS security_daily(
            day TEXT, severity TEXT, log_type TEXT, total INTEGER DEFAULT 0,
            PRIMARY KEY(day, severity, log_type));
        CREATE INDEX IF NOT EXISTS idx_sd_day ON security_daily(day);
    """)
    try: conn.execute("ALTER TABLE ip_info ADD COLUMN mac TEXT DEFAULT ''")
    except sqlite3.OperationalError: pass
    conn.commit(); conn.close()
    log.info("Database initialized")
    if MIKROTIK_ENABLED:
        log.info(f"MikroTik integration: enabled (host={MIKROTIK_HOST}, user={MIKROTIK_USER})")
    else:
        log.info("MikroTik integration: disabled (no credentials in .env)")

def purge_old_data():
    now = datetime.now()
    cutoff      = int((now - timedelta(days=RETENTION_DAYS)).timestamp())
    cutoff_day  = (now - timedelta(days=RETENTION_DAYS)).strftime("%Y-%m-%d")
    detail_day  = (now - timedelta(days=DETAIL_RETENTION_DAYS)).strftime("%Y-%m-%d")
    conn = db_connect()
    # long-term series + rollup: full RETENTION_DAYS
    conn.execute("DELETE FROM bandwidth_history WHERE ts < ?", (cutoff,))
    conn.execute("DELETE FROM system_stats WHERE ts < ?", (cutoff,))
    conn.execute("DELETE FROM web_activity WHERE day < ?", (cutoff_day,))
    conn.execute("DELETE FROM security_daily WHERE day < ?", (cutoff_day,))
    # (#3) per-event security detail is the bulk of growth -> shorter retention.
    # The rollup above already preserves the summary for the full window.
    conn.execute("DELETE FROM security_events WHERE day < ?", (detail_day,))
    conn.commit(); conn.close()

def flush_minute_buf():
    global _bw_buf, _sys_buf, _last_min
    now_min = int(time.time()) // 60 * 60
    if _last_min is None: _last_min = now_min; return
    if now_min <= _last_min: return
    conn = db_connect()
    if _bw_buf:
        avg_tx = sum(x[0] for x in _bw_buf) / len(_bw_buf)
        avg_rx = sum(x[1] for x in _bw_buf) / len(_bw_buf)
        conn.execute("INSERT OR REPLACE INTO bandwidth_history(ts,tx,rx) VALUES(?,?,?)", (_last_min, avg_tx, avg_rx))
    if _sys_buf:
        avg_cpu = sum(x[0] for x in _sys_buf) / len(_sys_buf)
        avg_mem = sum(x[1] for x in _sys_buf) / len(_sys_buf)
        avg_ses = int(sum(x[2] for x in _sys_buf) / len(_sys_buf))
        conn.execute("INSERT OR REPLACE INTO system_stats(ts,cpu,memory,sessions) VALUES(?,?,?,?)", (_last_min, avg_cpu, avg_mem, avg_ses))
    conn.commit(); conn.close()
    _bw_buf.clear(); _sys_buf.clear(); _last_min = now_min

# ── FortiGate API ──────────────────────────────────────────────────────────────
BASE = f"https://{FORTIGATE_HOST}"

def fg_get(path, params=None):
    r = requests.get(BASE + path, headers=HEADERS, params=params, verify=VERIFY_SSL, timeout=8)
    r.raise_for_status()
    return r.json()

def _norm_mac(m):
    if not m: return ""
    m = m.lower().strip()
    return m if re.match(r"^[0-9a-f:]{17}$", m) else ""

# ── MikroTik REST API ──────────────────────────────────────────────────────────
_mt_warn_logged = False

def mt_get(path):
    """Fetch from MikroTik REST API. Returns [] on any error."""
    global _mt_warn_logged
    if not MIKROTIK_ENABLED: return []
    try:
        r = requests.get(f"https://{MIKROTIK_HOST}/rest{path}",
                         auth=(MIKROTIK_USER, MIKROTIK_PASS),
                         verify=MIKROTIK_VERIFY_SSL, timeout=4)
        r.raise_for_status()
        _mt_warn_logged = False
        return r.json() or []
    except Exception as e:
        if not _mt_warn_logged:
            log.warning(f"MikroTik {path} failed: {e}")
            _mt_warn_logged = True
        return []

def merge_mikrotik_into(result):
    """Enrich result dict {ip: {mac, hostname}} with MikroTik ARP + DHCP leases."""
    if not MIKROTIK_ENABLED: return
    # 1) DHCP leases — best source for hostname on LAN
    for lease in mt_get("/ip/dhcp-server/lease"):
        ip = lease.get("address", "")
        if not ip: continue
        result.setdefault(ip, {"mac": "", "hostname": ""})
        mac = _norm_mac(lease.get("mac-address", ""))
        hn  = lease.get("host-name", "") or lease.get("comment", "")
        if mac and not result[ip]["mac"]: result[ip]["mac"] = mac
        if hn  and not result[ip]["hostname"]: result[ip]["hostname"] = hn
    # 2) ARP table — covers static IPs without DHCP
    for arp in mt_get("/ip/arp"):
        ip = arp.get("address", "")
        if not ip: continue
        result.setdefault(ip, {"mac": "", "hostname": ""})
        mac = _norm_mac(arp.get("mac-address", ""))
        if mac and not result[ip]["mac"]: result[ip]["mac"] = mac

def get_device_map():
    """รวมข้อมูลจาก DHCP + ARP + Device Inventory → {ip: {mac, hostname}}"""
    result = {}
    # 1) DHCP leases (best for hostname on devices that got IP from FortiGate)
    try:
        data = fg_get("/api/v2/monitor/system/dhcp", {"ipv6": False, "interface": ""})
        for entry in data.get("results", []):
            for lease in entry.get("list", []):
                ip = lease.get("ip", "")
                if not ip: continue
                result.setdefault(ip, {"mac":"", "hostname":""})
                mac = _norm_mac(lease.get("mac", ""))
                hn  = lease.get("hostname", "") or ""
                if mac and not result[ip]["mac"]: result[ip]["mac"] = mac
                if hn  and not result[ip]["hostname"]: result[ip]["hostname"] = hn
    except Exception as e: log.warning(f"DHCP fetch failed: {e}")

    # 2) ARP table (covers static IPs that don't use DHCP)
    try:
        data = fg_get("/api/v2/monitor/network/arp")
        for arp in data.get("results", []):
            ip = arp.get("ip", "")
            if not ip: continue
            result.setdefault(ip, {"mac":"", "hostname":""})
            mac = _norm_mac(arp.get("mac", ""))
            if mac and not result[ip]["mac"]: result[ip]["mac"] = mac
    except Exception as e: log.warning(f"ARP fetch failed: {e}")

    # 3) Device Inventory (rich info if Device Detection is enabled)
    for path in ("/api/v2/monitor/user/device/query", "/api/v2/monitor/user/device"):
        try:
            data = fg_get(path)
            for dev in data.get("results", []) or []:
                ipv4 = dev.get("ipv4_address") or dev.get("ip") or ""
                if not ipv4: continue
                result.setdefault(ipv4, {"mac":"", "hostname":""})
                mac = _norm_mac(dev.get("mac") or "")
                hn  = dev.get("hostname") or dev.get("host") or ""
                if mac and not result[ipv4]["mac"]: result[ipv4]["mac"] = mac
                if hn  and not result[ipv4]["hostname"]: result[ipv4]["hostname"] = hn
            break  # first endpoint that works
        except Exception: continue

    # 4) MikroTik ARP + DHCP (covers downstream LAN devices)
    merge_mikrotik_into(result)
    return result

def refresh_devices_and_names(dev_map):
    today = datetime.now().strftime("%Y-%m-%d")
    conn = db_connect()
    rows = conn.execute(
        "SELECT srcip, GROUP_CONCAT(site_host, ',') FROM web_activity WHERE day=? GROUP BY srcip", (today,)
    ).fetchall()
    for srcip, sites_str in rows:
        sites = [s.strip() for s in (sites_str or "").split(",") if s.strip()]
        site_device = detect_device_sites(sites)
        info = dev_map.get(srcip, {})
        hostname = info.get("hostname", "") or resolve_dns(srcip)
        mac = info.get("mac", "")
        row = conn.execute("SELECT last_ua, device_type, COALESCE(mac,'') FROM ip_info WHERE ip=?", (srcip,)).fetchone()
        current_ua = row[0] if row else ""
        current_type = row[1] if row else ""
        current_mac = row[2] if row else ""
        best_type = site_device or current_type or detect_device_ua(current_ua)
        best_mac  = mac or current_mac
        conn.execute("""INSERT INTO ip_info(ip,dhcp_name,device_type,last_ua,mac,last_seen)
            VALUES(?,?,?,?,?,datetime('now','localtime'))
            ON CONFLICT(ip) DO UPDATE SET
                dhcp_name=CASE WHEN excluded.dhcp_name!='' THEN excluded.dhcp_name ELSE dhcp_name END,
                device_type=CASE WHEN excluded.device_type!='' THEN excluded.device_type ELSE device_type END,
                last_ua=CASE WHEN excluded.last_ua!='' THEN excluded.last_ua ELSE last_ua END,
                mac=CASE WHEN excluded.mac!='' THEN excluded.mac ELSE mac END,
                last_seen=excluded.last_seen""", (srcip, hostname, best_type, current_ua, best_mac))
        if best_type or hostname:
            conn.execute("""UPDATE web_activity SET
                dhcp_name=CASE WHEN ?!='' THEN ? ELSE dhcp_name END,
                device_type=CASE WHEN ?!='' THEN ? ELSE device_type END
                WHERE day=? AND srcip=?""", (hostname, hostname, best_type, best_type, today, srcip))
    conn.commit(); conn.close()

def save_webfilter(wf_entries, dev_map):
    conn = db_connect()
    row = conn.execute("SELECT value FROM meta WHERE key='last_wf_ts'").fetchone()
    try: last_ts = int(row[0]) if row and row[0] not in (None, "") else 0
    except (TypeError, ValueError): last_ts = 0
    new_last_ts = last_ts; count = 0
    for entry in wf_entries:
        try: ts = int(entry.get("_metadata", {}).get("timestamp", 0) or 0)
        except (TypeError, ValueError): ts = 0
        if not ts or (last_ts and ts <= last_ts): continue
        srcip = entry.get("srcip", ""); hostname = entry.get("hostname", "") or entry.get("dstip", "")
        ua = entry.get("agent", ""); cat = entry.get("catdesc", "") or entry.get("cat", "")
        day = datetime.now().strftime("%Y-%m-%d")
        ls = datetime.now().strftime("%Y-%m-%d %H:%M")
        if not srcip: continue
        info = dev_map.get(srcip, {})
        dhcp_name = info.get("hostname", "")
        mac = info.get("mac", "")
        device_type = detect_device(ua)
        conn.execute("""INSERT INTO web_activity(day,srcip,site_host,dhcp_name,device_type,category,cnt,last_seen)
            VALUES(?,?,?,?,?,?,1,?) ON CONFLICT(day,srcip,site_host) DO UPDATE SET
                cnt=cnt+1, last_seen=excluded.last_seen,
                dhcp_name=CASE WHEN excluded.dhcp_name!='' THEN excluded.dhcp_name ELSE dhcp_name END,
                device_type=CASE WHEN excluded.device_type!='' THEN excluded.device_type ELSE device_type END""",
            (day, srcip, hostname, dhcp_name, device_type, cat, ls))
        conn.execute("""INSERT INTO ip_info(ip,dhcp_name,device_type,last_ua,mac,last_seen) VALUES(?,?,?,?,?,?)
            ON CONFLICT(ip) DO UPDATE SET
                dhcp_name=CASE WHEN excluded.dhcp_name!='' THEN excluded.dhcp_name ELSE dhcp_name END,
                device_type=CASE WHEN excluded.device_type!='' THEN excluded.device_type ELSE device_type END,
                last_ua=CASE WHEN excluded.last_ua!='' THEN excluded.last_ua ELSE last_ua END,
                mac=CASE WHEN excluded.mac!='' THEN excluded.mac ELSE mac END,
                last_seen=excluded.last_seen""", (srcip, dhcp_name, device_type, ua, mac, ls))
        if ts > new_last_ts: new_last_ts = ts
        count += 1
    if new_last_ts != last_ts:
        conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('last_wf_ts',?)", (str(new_last_ts),))
    conn.commit(); conn.close()
    if count > 0:
        log.info(f"Saved {count} new webfilter entries")
        refresh_devices_and_names(dev_map)

# ── Security threat collector (virus / IPS / app-ctrl / DNS filter) ────────────
THREAT_SOURCES = ("virus", "ips", "app-ctrl", "dns")

def _norm_severity(s):
    s = (s or "").lower()
    if s in ("critical","alert","emergency"): return "critical"
    if s in ("high","error"): return "high"
    if s in ("medium","warning"): return "medium"
    if s in ("low","notice","information","info"): return "low"
    return "low"

def _extract_threat(log_type, entry):
    """Return (threat_name, dst_host, category, action)."""
    if log_type == "virus":
        return (entry.get("virus") or entry.get("filename") or "virus",
                entry.get("hostname") or entry.get("dstip","") or "",
                entry.get("service") or "antivirus",
                entry.get("action","block"))
    if log_type == "ips":
        return (entry.get("attack") or entry.get("msg","ips"),
                entry.get("hostname") or entry.get("dstip","") or "",
                entry.get("attackid") and f"sig-{entry['attackid']}" or "ips",
                entry.get("action","detected"))
    if log_type == "app-ctrl":
        return (entry.get("app") or entry.get("msg","application"),
                entry.get("hostname") or entry.get("dstip","") or "",
                entry.get("appcat") or "application",
                entry.get("action","monitor"))
    if log_type == "dns":
        return (entry.get("qname") or entry.get("domain","dns"),
                entry.get("qname") or "",
                entry.get("catdesc") or "dns",
                entry.get("action","passthrough"))
    return ("unknown","","","")

def fetch_threat_logs():
    """Poll all 4 UTM log endpoints and persist new entries into security_events."""
    conn = db_connect()
    total_new = 0
    for log_type in THREAT_SOURCES:
        meta_key = f"last_threat_ts_{log_type}"
        row = conn.execute("SELECT value FROM meta WHERE key=?", (meta_key,)).fetchone()
        try: last_ts = int(row[0]) if row and row[0] not in (None,"") else 0
        except (TypeError, ValueError): last_ts = 0
        try:
            r = fg_get(f"/api/v2/log/memory/{log_type}", {"rows": 100})
        except Exception as e:
            log.warning(f"Threat fetch {log_type}: {e}"); continue
        entries = r.get("results") or []
        new_last = last_ts; count = 0
        for entry in entries:
            try: ts = int(entry.get("_metadata", {}).get("timestamp", 0) or 0)
            except (TypeError, ValueError): ts = 0
            if not ts or (last_ts and ts <= last_ts): continue
            srcip = entry.get("srcip") or ""
            if not srcip: continue
            threat, dst_host, category, action = _extract_threat(log_type, entry)
            severity = _norm_severity(entry.get("severity") or entry.get("level"))
            # DNS filter: bump severity if blocked or malicious category
            if log_type == "dns":
                cat = (entry.get("catdesc") or "").lower()
                if "botnet" in cat or "malicious" in cat or "phishing" in cat:
                    severity = "high"
                elif (action or "").lower() == "block":
                    severity = "medium"
            day = datetime.now().strftime("%Y-%m-%d")
            ls  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            conn.execute("""INSERT INTO security_events
                (day,srcip,log_type,threat,severity,action,category,dst_host,cnt,last_seen)
                VALUES(?,?,?,?,?,?,?,?,1,?)
                ON CONFLICT(day,srcip,log_type,threat,dst_host) DO UPDATE SET
                    cnt=cnt+1, last_seen=excluded.last_seen,
                    severity=CASE
                        WHEN excluded.severity='critical' THEN 'critical'
                        WHEN excluded.severity='high' AND security_events.severity NOT IN ('critical') THEN 'high'
                        WHEN excluded.severity='medium' AND security_events.severity NOT IN ('critical','high') THEN 'medium'
                        ELSE security_events.severity END""",
                (day, srcip, log_type, threat, severity, action, category, dst_host, ls))
            if ts > new_last: new_last = ts
            count += 1
        if new_last != last_ts:
            conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", (meta_key, str(new_last)))
        if count > 0:
            log.info(f"Threats {log_type}: +{count} entries")
            total_new += count
    if total_new > 0:
        # keep today's rollup in sync with the freshly-written/escalated detail
        _rollup_security_day(conn, datetime.now().strftime("%Y-%m-%d"))
    conn.commit(); conn.close()
    return total_new

# ── Background collector ───────────────────────────────────────────────────────
def collect_loop():
    global _last_min
    _last_min = int(time.time()) // 60 * 60
    _purge_counter = 0
    while True:
        try:
            sys_data = fg_get("/api/v2/monitor/system/resource/usage", {"scope": "global"})
            results = sys_data.get("results", {})
            def _first_current(key):
                lst = results.get(key) or []
                if not lst: return 0
                first = lst[0]
                return first.get("current", 0) if isinstance(first, dict) else (first or 0)
            cpu_val = _first_current("cpu")
            # FortiOS 7.2 ใช้ field 'mem' (ไม่ใช่ 'memory') และเก็บ sessions ใน 'session'
            mem_val = _first_current("mem") or _first_current("memory")
            ses_val = _first_current("session")
            tx_total = rx_total = 0.0
            try:
                iface_data = fg_get("/api/v2/monitor/system/interface", {"include_vlan": False})
                now_ts = time.time()
                for iname, idata in iface_data.get("results", {}).items():
                    if "wan" in iname.lower() or "port" in iname.lower():
                        cur_tx = idata.get("tx_bytes", 0)
                        cur_rx = idata.get("rx_bytes", 0)
                        if iname in _prev_iface:
                            prev = _prev_iface[iname]
                            dt = now_ts - prev["ts"]
                            if dt > 0:
                                d_tx = cur_tx - prev["tx"]
                                d_rx = cur_rx - prev["rx"]
                                # Guard against counter reset (reboot)
                                if d_tx >= 0: tx_total += (d_tx / dt) / 125000
                                if d_rx >= 0: rx_total += (d_rx / dt) / 125000
                        _prev_iface[iname] = {"tx": cur_tx, "rx": cur_rx, "ts": now_ts}
            except Exception: pass
            dev_map = get_device_map()
            try:
                wf_data = fg_get("/api/v2/log/memory/webfilter", {"rows": 100})
                save_webfilter(wf_data.get("results", []) or [], dev_map)
            except Exception as e: log.warning(f"Webfilter: {e}")
            try:
                refresh_devices_and_names(dev_map)
            except Exception as e: log.warning(f"Refresh devices: {e}")
            try:
                fetch_threat_logs()
            except Exception as e: log.warning(f"Threat logs: {e}")
            cache["system"]     = {"cpu": cpu_val, "memory": mem_val, "sessions": ses_val}
            cache["bandwidth"]  = {"tx": round(tx_total, 2), "rx": round(rx_total, 2)}
            cache["error"]      = None
            cache["last_update"] = datetime.now().strftime("%H:%M:%S")
            today = datetime.now().strftime("%Y-%m-%d")
            conn = db_connect()
            rows = conn.execute("""SELECT w.srcip, COALESCE(i.dhcp_name,''), COALESCE(i.device_type,''),
                SUM(w.cnt), MAX(w.last_seen), COALESCE(i.mac,'') FROM web_activity w LEFT JOIN ip_info i ON w.srcip=i.ip
                WHERE w.day=? GROUP BY w.srcip ORDER BY 4 DESC""", (today,)).fetchall()
            wf_live = []
            for r in rows:
                sites = conn.execute("SELECT site_host,cnt FROM web_activity WHERE day=? AND srcip=? ORDER BY cnt DESC LIMIT 10",
                    (today, r[0])).fetchall()
                wf_live.append({"ip":r[0],"hostname":r[1] or _dns_cache.get(r[0],""),"device":r[2],
                    "total":r[3],"last_seen":r[4],"mac":r[5],"sites":[{"host":s[0],"count":s[1]} for s in sites]})
            conn.close()
            cache["webfilter"] = wf_live
            _bw_buf.append((tx_total, rx_total)); _sys_buf.append((cpu_val, mem_val, ses_val))
            flush_minute_buf()
            _purge_counter += 1
            if _purge_counter >= 4320: purge_old_data(); _purge_counter = 0
        except Exception as e:
            cache["error"] = str(e); log.error(f"Collection error: {e}")
        time.sleep(REFRESH_SECONDS)

# ── Flask routes ───────────────────────────────────────────────────────────────
@app.route("/api/data")
def api_data():
    return jsonify({"system":cache["system"],"bandwidth":cache["bandwidth"],
        "webfilter":cache["webfilter"],"error":cache["error"],"last_update":cache["last_update"]})

@app.route("/api/history")
def api_history():
    range_ = request.args.get("range","day")
    conn = db_connect()
    if range_ == "day":
        since = int((datetime.now()-timedelta(hours=24)).timestamp())
        bw_grp = lambda ts: datetime.fromtimestamp(ts).strftime("%H:%M")
        wa_cond,wa_params = "day=?", (datetime.now().strftime("%Y-%m-%d"),)
    elif range_ == "week":
        since = int((datetime.now()-timedelta(days=7)).timestamp())
        bw_grp = lambda ts: datetime.fromtimestamp(ts).strftime("%d/%m")
        wa_cond,wa_params = "day>=?", ((datetime.now()-timedelta(days=7)).strftime("%Y-%m-%d"),)
    elif range_ == "month":
        since = int((datetime.now()-timedelta(days=30)).timestamp())
        bw_grp = lambda ts: datetime.fromtimestamp(ts).strftime("%d/%m")
        wa_cond,wa_params = "day>=?", ((datetime.now()-timedelta(days=30)).strftime("%Y-%m-%d"),)
    else:
        since = int((datetime.now()-timedelta(days=365)).timestamp())
        bw_grp = lambda ts: "W"+datetime.fromtimestamp(ts).strftime("%V/%Y")
        wa_cond,wa_params = "day>=?", ((datetime.now()-timedelta(days=365)).strftime("%Y-%m-%d"),)
    bw_rows = conn.execute("SELECT ts,tx,rx FROM bandwidth_history WHERE ts>=? ORDER BY ts", (since,)).fetchall()
    bw_grouped = defaultdict(lambda:{"tx_sum":0,"rx_sum":0,"n":0})
    for ts,tx,rx in bw_rows:
        k=bw_grp(ts); bw_grouped[k]["tx_sum"]+=tx; bw_grouped[k]["rx_sum"]+=rx; bw_grouped[k]["n"]+=1
    bandwidth=[{"label":k,"tx":round(v["tx_sum"]/v["n"],2),"rx":round(v["rx_sum"]/v["n"],2)} for k,v in sorted(bw_grouped.items())]
    wa_rows = conn.execute(f"""SELECT w.srcip,COALESCE(i.dhcp_name,''),COALESCE(i.device_type,''),SUM(w.cnt),MAX(w.last_seen),COALESCE(i.mac,'')
        FROM web_activity w LEFT JOIN ip_info i ON w.srcip=i.ip WHERE {wa_cond} GROUP BY w.srcip ORDER BY 4 DESC""", wa_params).fetchall()
    web_activity=[]
    for r in wa_rows:
        sites=conn.execute(f"SELECT site_host,SUM(cnt) FROM web_activity WHERE {wa_cond} AND srcip=? GROUP BY site_host ORDER BY 2 DESC LIMIT 10",
            wa_params+(r[0],)).fetchall()
        web_activity.append({"ip":r[0],"hostname":r[1] or _dns_cache.get(r[0],""),"device":r[2],"total":r[3],"last_seen":r[4],"mac":r[5],
            "sites":[{"host":s[0],"count":s[1]} for s in sites]})
    top_sites=[{"host":r[0],"count":r[1]} for r in conn.execute(
        f"SELECT site_host,SUM(cnt) FROM web_activity WHERE {wa_cond} GROUP BY site_host ORDER BY 2 DESC LIMIT 15",wa_params).fetchall()]
    conn.close()
    return jsonify({"range":range_,"bandwidth":bandwidth,"web_activity":web_activity,"top_sites":top_sites})

SEV_RANK = {"critical":4, "high":3, "medium":2, "low":1, "":0}

_THREAT_FILTER = "NOT (log_type='app-ctrl' AND action!='block')"

# ── security_daily rollup maintenance ────────────────────────────────────────────
# Severity of a (day,srcip,log_type,threat,dst_host) row can escalate over the day, so
# the rollup is recomputed wholesale per affected day (never incremented). Past days are
# frozen once the day rolls over; only "today" is refreshed each collection cycle.
def _rollup_security_day(conn, day):
    conn.execute("DELETE FROM security_daily WHERE day=?", (day,))
    conn.execute(f"""INSERT INTO security_daily(day,severity,log_type,total)
        SELECT day, severity, log_type, SUM(cnt) FROM security_events
        WHERE day=? AND {_THREAT_FILTER} GROUP BY severity, log_type""", (day,))

def _rebuild_recent_rollup(conn):
    """Recompute the whole detail-retention window (used after deletes that may have
    emptied a day). Days older than the window keep their already-frozen rollup."""
    for off in range(DETAIL_RETENTION_DAYS + 1):
        _rollup_security_day(conn, (datetime.now()-timedelta(days=off)).strftime("%Y-%m-%d"))

def backfill_security_daily():
    """Build the rollup for every day still present in base detail (idempotent).
    Run once at startup; days already pruned from detail keep their frozen rollup."""
    conn = db_connect()
    days = [r[0] for r in conn.execute("SELECT DISTINCT day FROM security_events")]
    for d in days:
        _rollup_security_day(conn, d)
    conn.commit(); conn.close()
    log.info(f"security_daily: rolled up {len(days)} day(s)")

def _threats_query(wa_cond, wa_params, rollup_cutoff=None):
    """Build threats payload — excludes app-ctrl monitor entries (those go to App Usage).
    When rollup_cutoff ('YYYY-MM-DD' lower bound) is given, the severity/type summary is
    read from the pre-aggregated security_daily rollup (cheap at week/month/year scale);
    the per-IP detail still comes from the base table."""
    conn = db_connect()
    summary = {"critical":0,"high":0,"medium":0,"low":0,"total":0}
    by_type = {t:0 for t in THREAT_SOURCES}
    if rollup_cutoff is not None:
        for sev, c in conn.execute(
                "SELECT severity, SUM(total) FROM security_daily WHERE day>=? GROUP BY severity",
                (rollup_cutoff,)):
            summary[sev] = summary.get(sev,0) + (c or 0); summary["total"] += (c or 0)
        for lt, c in conn.execute(
                "SELECT log_type, SUM(total) FROM security_daily WHERE day>=? GROUP BY log_type",
                (rollup_cutoff,)):
            by_type[lt] = by_type.get(lt,0) + (c or 0)
    else:
        for sev, lt, c in conn.execute(f"""SELECT severity, log_type, SUM(cnt) FROM security_events
                WHERE {wa_cond} AND {_THREAT_FILTER} GROUP BY severity, log_type""", wa_params):
            summary[sev] = summary.get(sev,0) + (c or 0)
            summary["total"] += (c or 0)
            by_type[lt] = by_type.get(lt,0) + (c or 0)
    # by_ip detail: ONE scan grouped in Python (replaces the old 1 + N-per-ip queries).
    # Same grain as before (srcip, log_type, threat); ip_info is joined for the few
    # result IPs in Python rather than per scanned row.
    detail_rows = conn.execute(f"""SELECT srcip, log_type, threat, severity, action, category, dst_host,
        SUM(cnt) AS c, MAX(last_seen) AS ls FROM security_events
        WHERE {wa_cond} AND {_THREAT_FILTER} GROUP BY srcip, log_type, threat""", wa_params).fetchall()
    ip_meta = {ip:(dn,dt,mac) for ip,dn,dt,mac in conn.execute(
        "SELECT ip, COALESCE(dhcp_name,''), COALESCE(device_type,''), COALESCE(mac,'') FROM ip_info")}
    conn.close()
    per_ip = {}
    for srcip, lt, threat, sev, action, cat, dst, c, ls in detail_rows:
        c = c or 0
        d = per_ip.get(srcip)
        if d is None: d = per_ip[srcip] = {"total":0, "last_seen":"", "threats":[]}
        d["total"] += c
        if (ls or "") > d["last_seen"]: d["last_seen"] = ls or ""
        d["threats"].append({"log_type":lt, "threat":threat, "severity":sev, "action":action,
                             "category":cat, "dst":dst, "cnt":c, "last_seen":ls})
    by_ip = []
    for srcip, d in sorted(per_ip.items(), key=lambda kv: kv[1]["total"], reverse=True):
        dn, dt, mac = ip_meta.get(srcip, ("","",""))
        threats = sorted(d["threats"], key=lambda t: t["cnt"], reverse=True)[:20]
        max_sev = max((t["severity"] for t in threats), key=lambda s: SEV_RANK.get(s,0), default="low")
        by_ip.append({
            "srcip": srcip, "hostname": dn or _dns_cache.get(srcip,""),
            "device": dt, "mac": mac,
            "total": d["total"], "last_seen": d["last_seen"], "max_severity": max_sev,
            "threats": threats,
        })
    return {"summary": summary, "by_type": by_type, "by_ip": by_ip}

def _app_usage_query(wa_cond, wa_params):
    """App Usage = app-ctrl entries where action != block (just monitor).
    ONE scan over the window; by_ip detail, top_apps and totals are all derived in
    Python (replaces the previous 1 + N-per-ip + separate top_apps query pattern)."""
    conn = db_connect()
    cond_all = f"{wa_cond} AND log_type='app-ctrl' AND action!='block'"
    rows = conn.execute(f"""SELECT srcip, threat, category, SUM(cnt) AS c, MAX(last_seen) AS ls
        FROM security_events WHERE {cond_all} GROUP BY srcip, threat""", wa_params).fetchall()
    ip_meta = {ip:(dn,dt,mac) for ip,dn,dt,mac in conn.execute(
        "SELECT ip, COALESCE(dhcp_name,''), COALESCE(device_type,''), COALESCE(mac,'') FROM ip_info")}
    conn.close()
    per_ip = {}
    app_tot = {}                 # threat -> [cnt, representative category]
    total_sessions = 0
    for srcip, threat, category, c, ls in rows:
        c = c or 0
        total_sessions += c
        d = per_ip.get(srcip)
        if d is None: d = per_ip[srcip] = {"total":0, "last_seen":"", "apps":[]}
        d["total"] += c
        if (ls or "") > d["last_seen"]: d["last_seen"] = ls or ""
        d["apps"].append({"name": threat, "category": category, "cnt": c, "last_seen": ls})
        at = app_tot.get(threat)
        if at is None: at = app_tot[threat] = [0, category]
        at[0] += c
    by_ip = []
    for srcip, d in sorted(per_ip.items(), key=lambda kv: kv[1]["total"], reverse=True):
        dn, dt, mac = ip_meta.get(srcip, ("","",""))
        apps = sorted(d["apps"], key=lambda a: a["cnt"], reverse=True)[:25]
        by_ip.append({
            "srcip": srcip, "hostname": dn or _dns_cache.get(srcip,""),
            "device": dt, "mac": mac,
            "total": d["total"], "last_seen": d["last_seen"], "apps": apps,
        })
    top_apps = sorted(({"name":k, "category":v[1], "cnt":v[0]} for k,v in app_tot.items()),
                      key=lambda a: a["cnt"], reverse=True)[:20]
    return {"total_sessions": total_sessions, "unique_ips": len(by_ip),
            "by_ip": by_ip, "top_apps": top_apps}

@app.route("/api/app-usage")
def api_app_usage():
    today = datetime.now().strftime("%Y-%m-%d")
    return jsonify(_app_usage_query("day=?", (today,)))

@app.route("/api/app-usage/history")
def api_app_usage_history():
    range_ = request.args.get("range","day")
    if range_ == "day":
        cond, params = "day=?", (datetime.now().strftime("%Y-%m-%d"),)
    elif range_ == "week":
        cond, params = "day>=?", ((datetime.now()-timedelta(days=7)).strftime("%Y-%m-%d"),)
    elif range_ == "month":
        cond, params = "day>=?", ((datetime.now()-timedelta(days=30)).strftime("%Y-%m-%d"),)
    else:
        cond, params = "day>=?", ((datetime.now()-timedelta(days=365)).strftime("%Y-%m-%d"),)
    payload = _app_usage_query(cond, params)
    payload["range"] = range_
    return jsonify(payload)

@app.route("/api/threats")
def api_threats():
    today = datetime.now().strftime("%Y-%m-%d")
    return jsonify(_threats_query("day=?", (today,)))

@app.route("/api/threats/history")
def api_threats_history():
    range_ = request.args.get("range","day")
    if range_ == "day":
        cond, params, cut = "day=?", (datetime.now().strftime("%Y-%m-%d"),), None
    elif range_ == "week":
        c = (datetime.now()-timedelta(days=7)).strftime("%Y-%m-%d");   cond, params, cut = "day>=?", (c,), c
    elif range_ == "month":
        c = (datetime.now()-timedelta(days=30)).strftime("%Y-%m-%d");  cond, params, cut = "day>=?", (c,), c
    else:
        c = (datetime.now()-timedelta(days=365)).strftime("%Y-%m-%d"); cond, params, cut = "day>=?", (c,), c
    payload = _threats_query(cond, params, rollup_cutoff=cut)
    payload["range"] = range_
    return jsonify(payload)

# ── URL rating lookup (FortiGuard) with 24h cache ─────────────────────────────
_rating_cache = {}  # {url: {"ts": float, "category": str, "subcategory": str}}
_RATING_TTL = 24 * 3600

def _lookup_rating(url):
    """Query FortiGate's utm/rating-lookup; cache result for 24h."""
    now = time.time()
    cached = _rating_cache.get(url)
    if cached and (now - cached["ts"]) < _RATING_TTL:
        return cached
    try:
        r = requests.post(f"{BASE}/api/v2/monitor/utm/rating-lookup",
                          headers={**HEADERS, "Content-Type": "application/json"},
                          json={"url": [url]}, verify=VERIFY_SSL, timeout=6)
        r.raise_for_status()
        results = r.json().get("results", [])
        if results:
            entry = {"ts": now,
                     "category": results[0].get("category", "") or "",
                     "subcategory": results[0].get("subcategory", "") or "",
                     "url": url}
            _rating_cache[url] = entry
            return entry
    except Exception as e:
        log.warning(f"Rating lookup failed for {url}: {e}")
    return {"ts": now, "category": "", "subcategory": "", "url": url, "error": True}

@app.route("/api/url-rating")
def api_url_rating():
    url = (request.args.get("url") or "").strip()
    if not url:
        return jsonify({"error": "missing url"}), 400
    # Allow comma-separated batch lookup
    urls = [u.strip() for u in url.split(",") if u.strip()][:20]
    out = [_lookup_rating(u) for u in urls]
    return jsonify({"results": out})

@app.route("/api/threat/delete", methods=["POST", "DELETE"])
def api_threat_delete():
    """Delete one or all rows matching given filters from security_events."""
    args = request.get_json(silent=True) or request.args
    srcip = (args.get("srcip") or "").strip()
    threat = (args.get("threat") or "").strip()
    day = (args.get("day") or "").strip()
    if not srcip and not threat:
        return jsonify({"error": "must specify srcip and/or threat"}), 400
    conn = db_connect()
    where, params = [], []
    if srcip:  where.append("srcip=?");  params.append(srcip)
    if threat: where.append("threat=?"); params.append(threat)
    if day:    where.append("day=?");    params.append(day)
    sql = "DELETE FROM security_events WHERE " + " AND ".join(where)
    cur = conn.execute(sql, params)
    deleted = cur.rowcount
    # keep the rollup consistent with the deletion
    if day:
        _rollup_security_day(conn, day)
    elif deleted:
        _rebuild_recent_rollup(conn)
    conn.commit(); conn.close()
    return jsonify({"deleted": deleted, "filter": dict(zip(["srcip","threat","day"],[srcip,threat,day]))})

@app.route("/api/status")
def api_status():
    return jsonify({"connected":cache["error"] is None and bool(cache["system"]),"host":FORTIGATE_HOST,"error":cache["error"]})

# ════════════════════════════════════════════════════════════════════════════════
# HTML Dashboard
# ════════════════════════════════════════════════════════════════════════════════
HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>FortiGate Monitor v2.2</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',system-ui,sans-serif;background:#0f1117;color:#e2e8f0;min-height:100vh}
.header{background:#1a1f2e;border-bottom:1px solid #2d3748;padding:14px 24px;display:flex;align-items:center;justify-content:space-between}
.header h1{font-size:1.3rem;font-weight:700;display:flex;align-items:center;gap:10px}
.logo{background:linear-gradient(135deg,#f97316,#ef4444);border-radius:8px;padding:4px 10px;font-size:.8rem;color:#fff;font-weight:800;letter-spacing:1px}
.hdr-right{display:flex;align-items:center;gap:14px}
.sbadge{display:flex;align-items:center;gap:6px;padding:5px 13px;border-radius:20px;font-size:.78rem;font-weight:600}
.sbadge.ok{background:#0f3d20;color:#4ade80;border:1px solid #166534}
.sbadge.err{background:#3d0f0f;color:#f87171;border:1px solid #7f1d1d}
.sdot{width:7px;height:7px;border-radius:50%}
.ok .sdot{background:#4ade80;animation:pulse 2s infinite}
.err .sdot{background:#f87171}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
.upd{font-size:.73rem;color:#64748b}
.tab-nav{background:#161b2a;border-bottom:1px solid #2d3748;padding:0 24px;display:flex;gap:2px}
.tbtn{padding:12px 18px;background:none;border:none;color:#64748b;font-size:.84rem;cursor:pointer;border-bottom:2px solid transparent;transition:.2s;font-family:inherit}
.tbtn:hover{color:#94a3b8}.tbtn.active{color:#60a5fa;border-bottom-color:#60a5fa}
.main{padding:20px;max-width:1700px;margin:0 auto}
.tab-panel{display:none}.tab-panel.active{display:block}
.errbanner{background:#2d1a1a;border:1px solid #7f1d1d;border-radius:10px;padding:12px 16px;margin-bottom:16px;color:#fca5a5;font-size:.86rem;display:none}
.errbanner.show{display:block}
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:13px;margin-bottom:20px}
.sc{background:#1a1f2e;border:1px solid #2d3748;border-radius:12px;padding:16px;position:relative;overflow:hidden}
.sc::before{content:'';position:absolute;top:0;left:0;right:0;height:3px}
.sc.cpu::before{background:linear-gradient(90deg,#f97316,#fb923c)}
.sc.mem::before{background:linear-gradient(90deg,#8b5cf6,#a78bfa)}
.sc.ses::before{background:linear-gradient(90deg,#06b6d4,#22d3ee)}
.sc.tx::before{background:linear-gradient(90deg,#10b981,#34d399)}
.sc.rx::before{background:linear-gradient(90deg,#3b82f6,#60a5fa)}
.sc-label{font-size:.72rem;color:#64748b;text-transform:uppercase;letter-spacing:.05em;margin-bottom:8px}
.sc-val{font-size:1.75rem;font-weight:700;line-height:1}
.sc-unit{font-size:.78rem;color:#64748b;margin-top:4px}
.chart-box{background:#1a1f2e;border:1px solid #2d3748;border-radius:12px;padding:18px;margin-bottom:20px}
.chart-box h3{font-size:.88rem;color:#94a3b8;margin-bottom:14px;display:flex;align-items:center;gap:8px}
.chart-box h3::before{content:'';width:3px;height:14px;border-radius:2px;background:#60a5fa}
.chart-wrap{position:relative;height:220px}
table{width:100%;border-collapse:collapse;font-size:.82rem}
table.resizable{table-layout:fixed}
table.resizable td{word-break:break-word;overflow-wrap:anywhere}
thead{background:#161b2a;position:sticky;top:0;z-index:1}
th{padding:10px 12px;text-align:left;font-weight:600;color:#94a3b8;border-bottom:1px solid #2d3748;font-size:.76rem;text-transform:uppercase;letter-spacing:.04em;position:relative;user-select:none;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
td{padding:9px 12px;border-bottom:1px solid #1e2535;vertical-align:middle}
tr:hover td{background:#1e2a3a}
.col-resize{position:absolute;top:0;right:0;width:6px;height:100%;cursor:col-resize;background:transparent;z-index:2}
.col-resize:hover,.col-resize.dragging{background:linear-gradient(90deg,transparent,#3b82f6 50%,transparent)}
body.resizing,body.resizing *{cursor:col-resize!important;user-select:none!important}
.tbl-wrap{background:#1a1f2e;border:1px solid #2d3748;border-radius:12px;overflow:hidden;margin-bottom:20px;max-height:480px;overflow-y:auto}
.chips{display:flex;flex-wrap:wrap;gap:4px;max-width:500px}
.chip{background:#1e2a3a;border:1px solid #2d3748;border-radius:12px;padding:2px 8px;font-size:.72rem;color:#94a3b8;cursor:default;white-space:nowrap}
.chip:hover{background:#253344;color:#cbd5e1}
.cnt{background:#1e3a5f;color:#60a5fa;border-radius:10px;padding:2px 9px;font-size:.8rem;font-weight:600}
.dev{font-size:.85rem}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:20px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.top-site-bar{display:flex;align-items:center;gap:8px;margin-bottom:6px}
.tsname{font-size:.8rem;color:#cbd5e1;width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tsbar-bg{flex:1;background:#1e2535;border-radius:4px;height:10px;overflow:hidden}
.tsbar-fill{height:100%;border-radius:4px;background:linear-gradient(90deg,#3b82f6,#60a5fa);transition:width .4s}
.tscount{font-size:.75rem;color:#475569;width:40px;text-align:right}
.section-title{font-size:.85rem;color:#64748b;margin-bottom:12px;padding-bottom:6px;border-bottom:1px solid #2d3748}
/* Security threats panel */
.threat-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:14px}
@media(max-width:700px){.threat-grid{grid-template-columns:repeat(2,1fr)}}
.tcard{border-radius:10px;padding:14px 16px;border:1px solid #2d3748;background:#1a1f2e}
.tcard.crit{background:linear-gradient(135deg,#3d0f0f 0%,#1a1f2e 100%);border-color:#7f1d1d}
.tcard.high{background:linear-gradient(135deg,#3d1f0f 0%,#1a1f2e 100%);border-color:#9a3412}
.tcard.med{background:linear-gradient(135deg,#3d2f0f 0%,#1a1f2e 100%);border-color:#854d0e}
.tcard.low{background:linear-gradient(135deg,#0f1f3d 0%,#1a1f2e 100%);border-color:#1e40af}
.tcard-label{font-size:.7rem;text-transform:uppercase;letter-spacing:.05em;font-weight:700;margin-bottom:4px}
.tcard.crit .tcard-label{color:#fca5a5}
.tcard.high .tcard-label{color:#fdba74}
.tcard.med  .tcard-label{color:#fde047}
.tcard.low  .tcard-label{color:#93c5fd}
.tcard-val{font-size:1.85rem;font-weight:700;line-height:1}
.tcard.crit .tcard-val{color:#fca5a5}
.tcard.high .tcard-val{color:#fb923c}
.tcard.med  .tcard-val{color:#facc15}
.tcard.low  .tcard-val{color:#60a5fa}
.sev-badge{display:inline-block;padding:2px 9px;border-radius:10px;font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.sev-badge.critical{background:#7f1d1d;color:#fca5a5}
.sev-badge.high{background:#7c2d12;color:#fdba74}
.sev-badge.medium{background:#713f12;color:#fde047}
.sev-badge.low{background:#1e3a8a;color:#93c5fd}
.threat-chip{background:#2d1414;border:1px solid #7f1d1d;color:#fca5a5;border-radius:10px;padding:2px 8px;font-size:.72rem;white-space:nowrap;font-family:monospace}
.threat-chip.high{background:#2d1f14;border-color:#9a3412;color:#fdba74}
.threat-chip.medium{background:#2d2914;border-color:#854d0e;color:#fde047}
.threat-chip.low{background:#142035;border-color:#1e40af;color:#93c5fd}
.threat-chip .lt{opacity:.6;margin-right:4px;text-transform:uppercase;font-size:.65rem}
.empty-good{padding:30px;text-align:center;color:#4ade80;background:#0f3d20;border:1px solid #166534;border-radius:10px;font-size:.95rem}
.row-actions{display:inline-flex;gap:4px;margin-left:4px}
.row-btn{background:#1e2535;border:1px solid #2d3748;color:#94a3b8;border-radius:6px;padding:2px 7px;font-size:.78rem;cursor:pointer;transition:.15s}
.row-btn:hover{background:#253344;color:#e2e8f0;border-color:#3b82f6}
.row-btn.del:hover{background:#3d0f0f;color:#fca5a5;border-color:#7f1d1d}
.cur-cat{display:block;font-size:.66rem;color:#475569;margin-top:2px;line-height:1.2}
.cur-cat.changed{color:#4ade80}
.cur-cat.same{color:#fb923c}
.cur-cat.checking{color:#64748b;font-style:italic}
.app-chip{background:#0f2a3d;border:1px solid #1e3a5f;color:#67e8f9;border-radius:10px;padding:2px 8px;font-size:.72rem;white-space:nowrap}
.app-chip .lt{opacity:.55;margin-right:4px;font-size:.65rem;color:#94a3b8}
.app-chip:hover{background:#1e3a5f}
.usage-stats{display:flex;gap:14px;font-size:.85rem;color:#94a3b8;padding:10px 16px;background:#161b2a;border-bottom:1px solid #2d3748}
.usage-stats b{color:#67e8f9;font-weight:600}
</style>
</head>
<body>
<div class="header">
  <h1><span class="logo">FG</span> FortiGate Monitor <span style="color:#475569;font-size:.9rem;font-weight:400">v2.2</span></h1>
  <div class="hdr-right">
    <div class="sbadge err" id="sBadge"><div class="sdot"></div><span id="sTxt">กำลังเชื่อมต่อ...</span></div>
    <div class="upd" id="lastUpd"></div>
  </div>
</div>

<div class="tab-nav">
  <button class="tbtn active" onclick="showTab('live',this)">🔴 Live</button>
  <button class="tbtn" onclick="showTab('h24',this)">📊 24 ชั่วโมง</button>
  <button class="tbtn" onclick="showTab('h7d',this)">📅 7 วัน</button>
  <button class="tbtn" onclick="showTab('h30d',this)">🗓️ 30 วัน</button>
  <button class="tbtn" onclick="showTab('h1y',this)">📆 1 ปี</button>
</div>

<div class="main">
  <div id="errBanner" class="errbanner"></div>

  <!-- ═══ LIVE TAB ═══ -->
  <div id="tab-live" class="tab-panel active">
    <div class="stats-grid">
      <div class="sc cpu"><div class="sc-label">CPU Usage</div><div class="sc-val"><span id="cpuV">--</span><span style="font-size:1rem">%</span></div></div>
      <div class="sc mem"><div class="sc-label">Memory Usage</div><div class="sc-val"><span id="memV">--</span><span style="font-size:1rem">%</span></div></div>
      <div class="sc ses"><div class="sc-label">Active Sessions</div><div class="sc-val" id="sesV">--</div></div>
      <div class="sc tx"><div class="sc-label">TX (ส่งออก)</div><div class="sc-val"><span id="txV">--</span></div><div class="sc-unit">Mbps</div></div>
      <div class="sc rx"><div class="sc-label">RX (รับเข้า)</div><div class="sc-val"><span id="rxV">--</span></div><div class="sc-unit">Mbps</div></div>
    </div>
    <div class="chart-box">
      <h3>Bandwidth Over Time (Mbps)</h3>
      <div class="chart-wrap"><canvas id="bwChart"></canvas></div>
    </div>
    <!-- Security Threats Panel -->
    <div class="threat-grid">
      <div class="tcard crit"><div class="tcard-label">⚠️ Critical</div><div class="tcard-val" id="tvCrit">0</div></div>
      <div class="tcard high"><div class="tcard-label">🔴 High</div><div class="tcard-val" id="tvHigh">0</div></div>
      <div class="tcard med"><div class="tcard-label">🟡 Medium</div><div class="tcard-val" id="tvMed">0</div></div>
      <div class="tcard low"><div class="tcard-label">🔵 Low</div><div class="tcard-val" id="tvLow">0</div></div>
    </div>
    <div class="tbl-wrap">
      <div style="padding:12px 16px;border-bottom:1px solid #2d3748;font-size:.84rem;color:#94a3b8;display:flex;align-items:center;justify-content:space-between">
        <span>🛡️ Security Threats (วันนี้)</span>
        <span style="font-size:.75rem;color:#475569">virus / IPS / DNS filter / app-ctrl</span>
      </div>
      <div id="thLive"></div>
    </div>
    <!-- Application Usage Panel -->
    <div class="tbl-wrap">
      <div style="padding:12px 16px;border-bottom:1px solid #2d3748;font-size:.84rem;color:#94a3b8;display:flex;align-items:center;justify-content:space-between">
        <span>📊 Application Usage (วันนี้)</span>
        <span style="font-size:.75rem;color:#475569">เครื่องไหนใช้แอปอะไร — monitor only</span>
      </div>
      <div class="usage-stats">
        <div>Sessions: <b id="auSess">0</b></div>
        <div>Active devices: <b id="auIPs">0</b></div>
      </div>
      <div id="auLive"></div>
    </div>
    <div class="tbl-wrap">
      <div style="padding:12px 16px;border-bottom:1px solid #2d3748;font-size:.84rem;color:#94a3b8;display:flex;align-items:center;justify-content:space-between">
        <span>🌐 Web Activity (วันนี้)</span>
        <span style="font-size:.75rem;color:#475569">เก็บข้อมูล RETENTION_DAYS วัน</span>
      </div>
      <div id="wfLive"></div>
    </div>
  </div>

  <!-- ═══ HISTORY TABS ═══ -->
  <div id="tab-h24"  class="tab-panel"><div id="cont-h24"></div></div>
  <div id="tab-h7d"  class="tab-panel"><div id="cont-h7d"></div></div>
  <div id="tab-h30d" class="tab-panel"><div id="cont-h30d"></div></div>
  <div id="tab-h1y"  class="tab-panel"><div id="cont-h1y"></div></div>
</div>

<script>
// ── Tab navigation ─────────────────────────────────────────────────────────────
function showTab(id, btn){
  document.querySelectorAll('.tab-panel').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.tbtn').forEach(b=>b.classList.remove('active'));
  document.getElementById('tab-'+id).classList.add('active');
  btn.classList.add('active');
  if(id!=='live') loadHistory(id);
}

// ── Chart.js common tooltip + crosshair plugin ─────────────────────────────────
const crosshairPlugin = {
  id:'crosshair',
  afterDraw(chart){
    if(chart._crosshairX==null) return;
    const ctx=chart.ctx, {top,bottom}=chart.chartArea;
    ctx.save();
    ctx.strokeStyle='rgba(148,163,184,0.4)';
    ctx.lineWidth=1;
    ctx.setLineDash([4,3]);
    ctx.beginPath();
    ctx.moveTo(chart._crosshairX,top);
    ctx.lineTo(chart._crosshairX,bottom);
    ctx.stroke();
    ctx.restore();
  }
};
Chart.register(crosshairPlugin);

function bwChartOpts(title){
  return {
    responsive:true, maintainAspectRatio:false,
    interaction:{mode:'index', intersect:false},
    plugins:{
      legend:{labels:{color:'#94a3b8',font:{size:11},boxWidth:12,padding:16}},
      tooltip:{
        enabled:true,
        mode:'index',
        intersect:false,
        backgroundColor:'rgba(15,17,23,0.92)',
        titleColor:'#cbd5e1',
        bodyColor:'#94a3b8',
        borderColor:'#2d3748',
        borderWidth:1,
        padding:10,
        callbacks:{
          title:function(items){return items[0]?items[0].label:'';},
          label:function(ctx){
            const val=Number(ctx.parsed.y);
            return ' '+ctx.dataset.label+': '+val.toFixed(2)+' Mbps';
          }
        }
      }
    },
    onHover(evt,elems,chart){
      if(evt.native){
        const rect=chart.canvas.getBoundingClientRect();
        chart._crosshairX=evt.native.clientX-rect.left;
      } else { chart._crosshairX=null; }
      chart.draw();
    },
    scales:{
      x:{ticks:{color:'#475569',font:{size:10},maxRotation:45},grid:{color:'#1e2535'}},
      y:{ticks:{color:'#475569',font:{size:10},callback:v=>v.toFixed(1)},grid:{color:'#1e2535'},beginAtZero:true,
         title:{display:true,text:'Mbps',color:'#475569',font:{size:10}}}
    }
  };
}

// ── Live bandwidth chart ────────────────────────────────────────────────────────
const bwCtx = document.getElementById('bwChart').getContext('2d');
const bwChart = new Chart(bwCtx,{
  type:'line',
  data:{
    labels:[],
    datasets:[
      {label:'TX (ส่งออก)',data:[],borderColor:'#10b981',backgroundColor:'rgba(16,185,129,0.08)',
       borderWidth:2,pointRadius:0,pointHoverRadius:5,pointHoverBackgroundColor:'#10b981',fill:true,tension:.35},
      {label:'RX (รับเข้า)',data:[],borderColor:'#3b82f6',backgroundColor:'rgba(59,130,246,0.08)',
       borderWidth:2,pointRadius:0,pointHoverRadius:5,pointHoverBackgroundColor:'#3b82f6',fill:true,tension:.35}
    ]
  },
  options: bwChartOpts('Bandwidth Over Time (Mbps)')
});

const MAX_POINTS=120;

function fN(n){return n===undefined||n===null?'--':Number(n).toLocaleString()}
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}

// ── Column resize: ลากขอบ th เพื่อย่อ/ขยายคอลัมน์ ─────────────────────────────
// เก็บความกว้างที่ user ตั้งไว้ — survive การ re-render ทุก 5 วินาทีของ Live tab
const _colWidths = {};  // {containerId: {colIdx: widthPx}}

function enableColResize(container){
  if(!container || !container.id) return;
  const cid = container.id;
  const table = container.querySelector('table');
  if(!table) return;
  const ths = table.querySelectorAll('thead th');
  if(!ths.length) return;

  // ถ้า user เคยลากคอลัมน์ไว้ก่อน → restore widths + switch เป็น fixed layout
  const saved = _colWidths[cid];
  if(saved && Object.keys(saved).length){
    table.classList.add('resizable');
    ths.forEach((th, i)=>{ if(saved[i]) th.style.width = saved[i] + 'px'; });
  }

  ths.forEach((th, idx)=>{
    if(idx === ths.length - 1) return;  // ไม่ใส่ handle ที่คอลัมน์สุดท้าย
    const handle = document.createElement('div');
    handle.className = 'col-resize';
    handle.title = 'ลากเพื่อปรับขนาด — ดับเบิ้ลคลิกเพื่อรีเซ็ต';
    th.appendChild(handle);

    handle.addEventListener('mousedown', e=>{
      e.preventDefault(); e.stopPropagation();
      // ครั้งแรกที่ลาก: snapshot ทุก col widths + switch table เป็น fixed layout
      // (ป้องกัน col อื่นกระโดดเมื่อย่อ/ขยาย col ใดๆ)
      if(!_colWidths[cid]){
        _colWidths[cid] = {};
        // ไม่ snapshot column สุดท้าย — ให้ดูดซับ space ที่เปลี่ยน
        ths.forEach((t, i)=>{
          if(i === ths.length - 1) return;
          const w = t.offsetWidth;
          _colWidths[cid][i] = w;
          t.style.width = w + 'px';
        });
        table.classList.add('resizable');
      }
      const startX = e.clientX, startW = th.offsetWidth;
      handle.classList.add('dragging');
      document.body.classList.add('resizing');
      const onMove = ev=>{
        const w = Math.max(40, startW + (ev.clientX - startX));
        th.style.width = w + 'px';
        _colWidths[cid][idx] = w;
      };
      const onUp = ()=>{
        handle.classList.remove('dragging');
        document.body.classList.remove('resizing');
        document.removeEventListener('mousemove', onMove);
        document.removeEventListener('mouseup', onUp);
      };
      document.addEventListener('mousemove', onMove);
      document.addEventListener('mouseup', onUp);
    });

    // ดับเบิ้ลคลิกที่ขอบ = reset ทุก column ในตารางนั้นกลับเป็น auto layout
    handle.addEventListener('dblclick', e=>{
      e.preventDefault(); e.stopPropagation();
      delete _colWidths[cid];
      table.classList.remove('resizable');
      ths.forEach(t=> t.style.width = '');
    });
  });
}

function threatTable(data){
  if(!data || !data.length) return '<div class="empty-good">✅ ไม่พบภัยคุกคามในช่วงเวลาที่เลือก — ระบบทำงานปกติ</div>';
  return '<table><thead><tr><th>#</th><th>IP</th><th>MAC</th><th>ชื่อเครื่อง</th><th>Device</th><th>Severity</th><th>Threats</th><th>Count</th><th>Last Seen</th><th>Actions</th></tr></thead><tbody>'+
    data.map((r,i)=>{
      const sev = (r.max_severity||'low').toLowerCase();
      const chips = (r.threats||[]).slice(0,15).map(t=>{
        const tsev = (t.severity||'low').toLowerCase();
        const lt = (t.log_type||'').replace('app-ctrl','app');
        const title = `[${t.log_type}] ${t.threat} → ${t.dst||'-'} (${t.action}, ${t.cnt}x) | original cat: ${t.category||'-'}`;
        // ใช้ data attribute เก็บ threat name + log_type ให้ recheck เรียก
        return `<span class="threat-chip ${tsev}" title="${esc(title)}" data-threat="${esc(t.threat)}" data-logtype="${esc(t.log_type)}" data-origcat="${esc(t.category||'')}">
          <span class="lt">${esc(lt)}</span>${esc(t.threat).slice(0,60)}
          <span class="cur-cat"></span>
        </span>`;
      }).join('') || '-';
      const ipEsc = esc(r.srcip);
      return `<tr data-srcip="${ipEsc}">
        <td style="color:#475569">${i+1}</td>
        <td style="font-family:monospace;font-weight:600">${ipEsc}</td>
        <td style="font-family:monospace;color:#94a3b8;font-size:.78em">${r.mac?esc(r.mac):'<span style="color:#334155">-</span>'}</td>
        <td>${r.hostname && r.hostname!==r.srcip ? esc(r.hostname) : '<span style="color:#334155">-</span>'}</td>
        <td class="dev">${esc(r.device||'-')}</td>
        <td><span class="sev-badge ${sev}">${sev}</span></td>
        <td><div class="chips">${chips}</div></td>
        <td><span class="cnt">${fN(r.total)}</span></td>
        <td style="color:#64748b;font-size:.76em">${esc(r.last_seen||'-')}</td>
        <td>
          <div class="row-actions">
            <button class="row-btn" title="ตรวจ category ปัจจุบันใน FortiGuard" onclick="recheckThreats(this)">🔄</button>
            <button class="row-btn del" title="ลบ row นี้ออกจากฐานข้อมูล" onclick="deleteThreatRow(this,'${ipEsc}')">🗑️</button>
          </div>
        </td>
      </tr>`;
    }).join('') + '</tbody></table>';
}

// Re-check FortiGuard category for all threats in a row + show current vs original
async function recheckThreats(btn){
  const tr = btn.closest('tr');
  const chips = tr.querySelectorAll('.threat-chip[data-threat]');
  if(!chips.length) return;
  btn.disabled = true; btn.textContent = '⏳';
  chips.forEach(c=>{
    const cc = c.querySelector('.cur-cat');
    if(cc){ cc.textContent='checking...'; cc.className='cur-cat checking'; }
  });
  // Batch query — DNS threats are domains; others may not be ratable
  const dnsThreats = Array.from(chips).filter(c=>c.dataset.logtype==='dns');
  const urls = dnsThreats.map(c=>c.dataset.threat).filter(Boolean);
  if(!urls.length){
    chips.forEach(c=>{
      const cc = c.querySelector('.cur-cat');
      if(cc){ cc.textContent = '(ไม่ใช่ DNS — recheck ไม่ได้)'; cc.className='cur-cat'; }
    });
    btn.disabled = false; btn.textContent = '🔄';
    return;
  }
  try{
    const r = await (await fetch('/api/url-rating?url='+encodeURIComponent(urls.join(',')))).json();
    const map = {};
    (r.results||[]).forEach(x=>{ map[x.url] = x; });
    chips.forEach(c=>{
      const cc = c.querySelector('.cur-cat');
      if(!cc) return;
      if(c.dataset.logtype !== 'dns'){ cc.textContent=''; return; }
      const t = c.dataset.threat;
      const orig = (c.dataset.origcat||'').toLowerCase();
      const cur = map[t];
      if(!cur){ cc.textContent='ไม่พบ rating'; cc.className='cur-cat'; return; }
      const fullCat = (cur.category||'') + (cur.subcategory?' / '+cur.subcategory:'');
      // ถ้าตอนนี้ไม่ใช่ malicious/phishing/botnet → category เปลี่ยน (น่าจะ FP)
      const curLow = (cur.category+' '+cur.subcategory).toLowerCase();
      const isStillBad = curLow.includes('malicious')||curLow.includes('phishing')||curLow.includes('botnet')||curLow.includes('newly observed');
      cc.textContent = '↻ Now: '+fullCat;
      cc.className = 'cur-cat ' + (isStillBad ? 'same' : 'changed');
    });
  }catch(e){
    console.error(e);
    chips.forEach(c=>{
      const cc=c.querySelector('.cur-cat');
      if(cc){ cc.textContent='error'; cc.className='cur-cat'; }
    });
  }
  btn.disabled = false; btn.textContent = '🔄';
}

async function deleteThreatRow(btn, srcip){
  if(!confirm('ลบทุก threat ของ IP '+srcip+' จากฐานข้อมูลใช่ไหม?')) return;
  btn.disabled = true; btn.textContent = '⏳';
  try{
    const today = new Date().toISOString().slice(0,10);
    const r = await (await fetch('/api/threat/delete?srcip='+encodeURIComponent(srcip)+'&day='+today, {method:'POST'})).json();
    if(r.deleted >= 0){
      btn.closest('tr').style.opacity = '0.4';
      btn.closest('tr').style.textDecoration = 'line-through';
      btn.textContent = '✓';
    }
  }catch(e){ console.error(e); btn.textContent = '✗'; btn.disabled = false; }
}

function appUsageTable(data){
  if(!data || !data.length) return '<p style="color:#475569;padding:20px;text-align:center">ยังไม่มีข้อมูล Application Usage<br><span style="font-size:.78em">(ต้องเปิด Application Control บน FortiGate ก่อน)</span></p>';
  return '<table><thead><tr><th>#</th><th>IP</th><th>MAC</th><th>ชื่อเครื่อง</th><th>Device</th><th>Apps ที่ใช้</th><th>Sessions</th><th>Last Seen</th></tr></thead><tbody>'+
    data.map((r,i)=>{
      const chips = (r.apps||[]).slice(0,25).map(a=>{
        const cat = a.category || '';
        const title = `${a.name} [${cat}] — ${a.cnt} sessions, last: ${a.last_seen}`;
        return `<span class="app-chip" title="${esc(title)}"><span class="lt">${esc(cat.slice(0,12))}</span>${esc(a.name)}</span>`;
      }).join('') || '-';
      return `<tr>
        <td style="color:#475569">${i+1}</td>
        <td style="font-family:monospace;font-weight:600">${esc(r.srcip)}</td>
        <td style="font-family:monospace;color:#94a3b8;font-size:.78em">${r.mac?esc(r.mac):'<span style="color:#334155">-</span>'}</td>
        <td>${r.hostname && r.hostname!==r.srcip ? esc(r.hostname) : '<span style="color:#334155">-</span>'}</td>
        <td class="dev">${esc(r.device||'-')}</td>
        <td><div class="chips">${chips}</div></td>
        <td><span class="cnt">${fN(r.total)}</span></td>
        <td style="color:#64748b;font-size:.76em">${esc(r.last_seen||'-')}</td>
      </tr>`;
    }).join('') + '</tbody></table>';
}

function applyThreatSummary(s){
  document.getElementById('tvCrit').textContent = fN(s.critical||0);
  document.getElementById('tvHigh').textContent = fN(s.high||0);
  document.getElementById('tvMed').textContent  = fN(s.medium||0);
  document.getElementById('tvLow').textContent  = fN(s.low||0);
}

function wfTable(data){
  if(!data||!data.length) return '<p style="color:#475569;padding:20px;text-align:center">ยังไม่มีข้อมูล Web Filter Log</p>';
  return '<table><thead><tr><th>#</th><th>IP</th><th>MAC</th><th>ชื่อเครื่อง</th><th>Device</th><th>เว็บที่เข้า</th><th>Req.</th><th>Last Seen</th></tr></thead><tbody>'+
    data.map((w,i)=>`<tr>
      <td style="color:#475569">${i+1}</td>
      <td style="font-family:monospace;font-weight:600">${esc(w.ip)}</td>
      <td style="font-family:monospace;color:#94a3b8;font-size:.78em">${w.mac?esc(w.mac):'<span style="color:#334155">-</span>'}</td>
      <td>${w.hostname&&w.hostname!==w.ip?`<span style="color:#e2e8f0">${esc(w.hostname)}</span>`:'<span style="color:#334155">-</span>'}</td>
      <td class="dev">${esc(w.device||'-')}</td>
      <td><div class="chips">${(w.sites||[]).map(s=>`<span class="chip" title="${esc(s.host)} (${s.count}x)">${esc(s.host)}</span>`).join('')||'-'}</div></td>
      <td><span class="cnt">${fN(w.total)}</span></td>
      <td style="color:#64748b;font-size:.76em">${esc(w.last_seen||'-')}</td>
    </tr>`).join('')+'</tbody></table>';
}

// ── Live data fetch ─────────────────────────────────────────────────────────────
async function fetchLive(){
  try{
    const d=await(await fetch('/api/data')).json();
    const eb=document.getElementById('errBanner');
    if(d.error){eb.textContent='⚠️ '+d.error;eb.classList.add('show');
      document.getElementById('sBadge').className='sbadge err';
      document.getElementById('sTxt').textContent='ไม่ได้เชื่อมต่อ';return;}
    eb.classList.remove('show');
    document.getElementById('sBadge').className='sbadge ok';
    document.getElementById('sTxt').textContent='เชื่อมต่อแล้ว';
    if(d.last_update) document.getElementById('lastUpd').textContent='อัปเดต: '+d.last_update;
    const s=d.system||{};
    document.getElementById('cpuV').textContent=s.cpu??'--';
    document.getElementById('memV').textContent=s.memory??'--';
    document.getElementById('sesV').textContent=fN(s.sessions);
    const bw=d.bandwidth||{};
    document.getElementById('txV').textContent=bw.tx??'--';
    document.getElementById('rxV').textContent=bw.rx??'--';
    // Update live chart
    const now=new Date().toLocaleTimeString('th-TH',{hour:'2-digit',minute:'2-digit',second:'2-digit'});
    if(bwChart.data.labels.length>=MAX_POINTS){bwChart.data.labels.shift();bwChart.data.datasets[0].data.shift();bwChart.data.datasets[1].data.shift();}
    bwChart.data.labels.push(now);
    bwChart.data.datasets[0].data.push(bw.tx||0);
    bwChart.data.datasets[1].data.push(bw.rx||0);
    bwChart.update('none');
    // Web activity table
    const wfLive=document.getElementById('wfLive');
    wfLive.innerHTML=wfTable(d.webfilter||[]);
    enableColResize(wfLive);
    // Threats
    try {
      const t = await (await fetch('/api/threats')).json();
      applyThreatSummary(t.summary||{});
      const thLive = document.getElementById('thLive');
      thLive.innerHTML = threatTable(t.by_ip||[]);
      enableColResize(thLive);
    } catch(e){ console.error('threats fetch:', e); }
    // App Usage
    try {
      const a = await (await fetch('/api/app-usage')).json();
      document.getElementById('auSess').textContent = fN(a.total_sessions||0);
      document.getElementById('auIPs').textContent = fN(a.unique_ips||0);
      const auLive = document.getElementById('auLive');
      auLive.innerHTML = appUsageTable(a.by_ip||[]);
      enableColResize(auLive);
    } catch(e){ console.error('app-usage fetch:', e); }
  }catch(e){console.error(e);}
}

// ── History tabs ───────────────────────────────────────────────────────────────
const histCharts={};
const loaded={};

function topSitesHtml(sites){
  if(!sites||!sites.length) return '<p style="color:#475569;font-size:.8rem">ยังไม่มีข้อมูล</p>';
  const max=sites[0].count||1;
  return sites.map(s=>`
    <div class="top-site-bar">
      <div class="tsname" title="${esc(s.host)}">${esc(s.host)}</div>
      <div class="tsbar-bg"><div class="tsbar-fill" style="width:${Math.round(s.count/max*100)}%"></div></div>
      <div class="tscount">${fN(s.count)}</div>
    </div>`).join('');
}

async function loadHistory(tabId){
  if(loaded[tabId]) return;
  loaded[tabId]=true;
  const rangeMap={h24:'day',h7d:'week',h30d:'month',h1y:'year'};
  const labelMap={h24:'24 ชั่วโมงที่ผ่านมา',h7d:'7 วันที่ผ่านมา',h30d:'30 วันที่ผ่านมา',h1y:'365 วันที่ผ่านมา'};
  const range=rangeMap[tabId];
  const cont=document.getElementById('cont-'+tabId);
  cont.innerHTML='<p style="color:#475569;padding:20px">กำลังโหลด...</p>';
  try{
    const d=await(await fetch('/api/history?range='+range)).json();
    cont.innerHTML=`
      <div class="chart-box">
        <h3>Bandwidth – ${labelMap[tabId]}</h3>
        <div class="chart-wrap"><canvas id="bwH-${tabId}"></canvas></div>
      </div>
      <div class="threat-grid">
        <div class="tcard crit"><div class="tcard-label">⚠️ Critical</div><div class="tcard-val" id="tvCrit-${tabId}">0</div></div>
        <div class="tcard high"><div class="tcard-label">🔴 High</div><div class="tcard-val" id="tvHigh-${tabId}">0</div></div>
        <div class="tcard med"><div class="tcard-label">🟡 Medium</div><div class="tcard-val" id="tvMed-${tabId}">0</div></div>
        <div class="tcard low"><div class="tcard-label">🔵 Low</div><div class="tcard-val" id="tvLow-${tabId}">0</div></div>
      </div>
      <div class="tbl-wrap">
        <div style="padding:12px 16px;border-bottom:1px solid #2d3748;font-size:.84rem;color:#94a3b8">
          🛡️ Security Threats – ${labelMap[tabId]}
        </div>
        <div id="th-${tabId}"></div>
      </div>
      <div class="tbl-wrap">
        <div style="padding:12px 16px;border-bottom:1px solid #2d3748;font-size:.84rem;color:#94a3b8">
          📊 Application Usage – ${labelMap[tabId]}
        </div>
        <div class="usage-stats">
          <div>Sessions: <b id="auSess-${tabId}">0</b></div>
          <div>Active devices: <b id="auIPs-${tabId}">0</b></div>
        </div>
        <div id="au-${tabId}"></div>
      </div>
      <div class="grid2">
        <div class="chart-box">
          <h3>Top 15 Sites</h3>
          <div id="ts-${tabId}" style="max-height:340px;overflow-y:auto"></div>
        </div>
        <div></div>
      </div>
      <div class="tbl-wrap">
        <div style="padding:12px 16px;border-bottom:1px solid #2d3748;font-size:.84rem;color:#94a3b8">
          🌐 Web Activity – ${labelMap[tabId]}
        </div>
        <div id="wf-${tabId}"></div>
      </div>`;
    // Bandwidth chart
    const bwData=d.bandwidth||[];
    const hCtx=document.getElementById('bwH-'+tabId).getContext('2d');
    if(histCharts[tabId]) histCharts[tabId].destroy();
    histCharts[tabId]=new Chart(hCtx,{
      type:'line',
      data:{
        labels:bwData.map(b=>b.label),
        datasets:[
          {label:'TX (ส่งออก)',data:bwData.map(b=>b.tx),borderColor:'#10b981',backgroundColor:'rgba(16,185,129,0.08)',
           borderWidth:2,pointRadius:bwData.length>60?0:3,pointHoverRadius:6,pointHoverBackgroundColor:'#10b981',fill:true,tension:.3},
          {label:'RX (รับเข้า)',data:bwData.map(b=>b.rx),borderColor:'#3b82f6',backgroundColor:'rgba(59,130,246,0.08)',
           borderWidth:2,pointRadius:bwData.length>60?0:3,pointHoverRadius:6,pointHoverBackgroundColor:'#3b82f6',fill:true,tension:.3}
        ]
      },
      options: bwChartOpts('Bandwidth')
    });
    // Top sites
    document.getElementById('ts-'+tabId).innerHTML=topSitesHtml(d.top_sites||[]);
    // Web activity table
    const wfEl=document.getElementById('wf-'+tabId);
    wfEl.innerHTML=wfTable(d.web_activity||[]);
    enableColResize(wfEl);
    // Threats (history)
    try {
      const t = await (await fetch('/api/threats/history?range='+range)).json();
      const s = t.summary||{};
      document.getElementById('tvCrit-'+tabId).textContent = fN(s.critical||0);
      document.getElementById('tvHigh-'+tabId).textContent = fN(s.high||0);
      document.getElementById('tvMed-'+tabId).textContent  = fN(s.medium||0);
      document.getElementById('tvLow-'+tabId).textContent  = fN(s.low||0);
      const thEl = document.getElementById('th-'+tabId);
      thEl.innerHTML = threatTable(t.by_ip||[]);
      enableColResize(thEl);
    } catch(e){ console.error('threats history:', e); }
    // App Usage (history)
    try {
      const a = await (await fetch('/api/app-usage/history?range='+range)).json();
      document.getElementById('auSess-'+tabId).textContent = fN(a.total_sessions||0);
      document.getElementById('auIPs-'+tabId).textContent  = fN(a.unique_ips||0);
      const auEl = document.getElementById('au-'+tabId);
      auEl.innerHTML = appUsageTable(a.by_ip||[]);
      enableColResize(auEl);
    } catch(e){ console.error('app-usage history:', e); }
  }catch(e){cont.innerHTML='<p style="color:#f87171;padding:20px">เกิดข้อผิดพลาด: '+e.message+'</p>';}
}

// ── Start ──────────────────────────────────────────────────────────────────────
fetchLive();
setInterval(fetchLive, REFRESH_SEC * 1000);
</script>
</body>
</html>"""

HTML_TEMPLATE = HTML_TEMPLATE.replace("RETENTION_DAYS", str(RETENTION_DAYS))
HTML_TEMPLATE = HTML_TEMPLATE.replace("REFRESH_SEC", str(REFRESH_SECONDS))

@app.route("/")
def index():
    return HTML_TEMPLATE

# ── Main ────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    backfill_security_daily()
    t = threading.Thread(target=collect_loop, daemon=True)
    t.start()
    log.info("Dashboard v2.2 starting - http://0.0.0.0:5000")
    app.run(host="0.0.0.0",port=5000,debug=False)
