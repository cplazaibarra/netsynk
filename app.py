#!/usr/bin/env python3
"""
Netsync — Sistema Unificado de Inventario CMDB
Combina sincronización de agentes Wazuh con descubrimiento Nmap.
Llave maestra: MAC address → IPInterface en iTop.
Puerto: 5004
"""

import base64
import json
import os
import socket
import sqlite3
import psycopg2
from psycopg2.extras import RealDictCursor
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import secrets
import zoneinfo

os.environ['TZ'] = 'America/Santiago'
try:
    time.tzset()
except AttributeError:
    pass

def get_app_timezone():
    tz_str = get_setting("app_timezone", "America/Santiago")
    try:
        return zoneinfo.ZoneInfo(tz_str)
    except Exception:
        return zoneinfo.ZoneInfo("America/Santiago")

def now_tz():
    return datetime.now(get_app_timezone())

BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
DB_PATH    = os.path.join(BASE_DIR, "sync_inventario.db")
TMPL_PATH  = os.path.join(BASE_DIR, "templates", "index.html")
LOG_LOCK   = threading.Lock()
SYNC_LOCK  = threading.Lock()
_sync_running = False
_sync_cancel_requested = False
ACTIVE_SESSIONS = {}

# ─────────────────────────────────────────────────────────────────────────────
# DATABASE
# ─────────────────────────────────────────────────────────────────────────────

class PGConnWrapper:
    def __init__(self, conn):
        self.conn = conn
    def cursor(self):
        return PGCursorWrapper(self.conn.cursor(cursor_factory=RealDictCursor))
    def execute(self, sql, params=None):
        cur = self.cursor()
        return cur.execute(sql, params)
    def executescript(self, sql):
        cur = self.cursor()
        cur.execute(sql)
        return cur

    def fetchone(self):
        return self.cursor().fetchone()

    def fetchall(self):
        return self.cursor().fetchall()
    def commit(self):
        self.conn.commit()
    def close(self):
        self.conn.close()

class PGCursorWrapper:
    def __init__(self, cur):
        self.cur = cur
    def _convert_sql(self, sql):
        sql = sql.replace("?", "%s")
        sql = sql.replace("AUTOINCREMENT", "")
        if "INSERT OR IGNORE INTO settings" in sql:
            sql = sql.replace("INSERT OR IGNORE INTO settings", "INSERT INTO settings") + " ON CONFLICT (key) DO NOTHING"
        elif "INSERT OR REPLACE INTO settings" in sql:
            sql = sql.replace("INSERT OR REPLACE INTO settings", "INSERT INTO settings") + " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        elif "INSERT OR IGNORE INTO devices" in sql:
            sql = sql.replace("INSERT OR IGNORE INTO devices", "INSERT INTO devices") + " ON CONFLICT (mac) DO NOTHING"
        elif "INSERT OR REPLACE INTO devices" in sql:
            sql = sql.replace("INSERT OR REPLACE INTO devices", "INSERT INTO devices") + " ON CONFLICT (mac) DO UPDATE SET ip=EXCLUDED.ip, hostname=EXCLUDED.hostname, alias=EXCLUDED.alias, last_seen=EXCLUDED.last_seen, status=EXCLUDED.status, vendor=EXCLUDED.vendor"
        elif "INSERT OR IGNORE INTO" in sql:
            sql = sql.replace("INSERT OR IGNORE INTO", "INSERT INTO")
        elif "INSERT OR REPLACE INTO" in sql:
            sql = sql.replace("INSERT OR REPLACE INTO", "INSERT INTO")
        return sql
    def executescript(self, sql):
        self.cur.execute(self._convert_sql(sql))
        return self
    def execute(self, sql, params=None):
        conv_sql = self._convert_sql(sql)
        if "INSERT INTO settings" in sql and "ON CONFLICT" not in sql:
            conv_sql = "INSERT INTO settings (key, value) VALUES (%s, %s) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        elif "INSERT INTO users" in sql and "ON CONFLICT" not in sql:
            conv_sql = "INSERT INTO users (username, password, role) VALUES (%s, %s, %s) ON CONFLICT (username) DO NOTHING"
        self.cur.execute(conv_sql, params)
        return self

    def __getitem__(self, item):
        row = self.fetchone()
        if row is None:
            return None
        if isinstance(row, dict):
            return list(row.values())[item]
        return row[item]
    def fetchone(self):
        return self.cur.fetchone()
    def fetchall(self):
        return self.cur.fetchall()
    @property
    def rowcount(self):
        return self.cur.rowcount

def get_db():
    conn = psycopg2.connect(
        host=os.environ.get("DB_HOST", "localhost"),
        port=os.environ.get("DB_PORT", "5432"),
        dbname=os.environ.get("DB_NAME", "sync_inventario"),
        user=os.environ.get("DB_USER", "sync_user"),
        password=os.environ.get("DB_PASSWORD", "sync_password_2026")
    )
    return PGConnWrapper(conn)

def init_db():
    conn = get_db()
    c = conn
    c.executescript("""
    CREATE TABLE IF NOT EXISTS settings (
        key   TEXT PRIMARY KEY,
        value TEXT
    );

    CREATE TABLE IF NOT EXISTS devices (
        mac              TEXT PRIMARY KEY,
        ip               TEXT,
        hostname         TEXT,
        alias            TEXT,
        owner            TEXT,
        group_name       TEXT,
        source           TEXT DEFAULT 'nmap',
        wazuh_agent_id   TEXT,
        itop_ci_id       INTEGER,
        itop_interface_id INTEGER,
        last_seen        TEXT,
        status           TEXT DEFAULT 'unknown',
        vendor           TEXT,
        notes            TEXT,
        os_name          TEXT,
        cpu_info         TEXT,
        ram_mb           TEXT
    );

    CREATE TABLE IF NOT EXISTS segments (
        id      SERIAL PRIMARY KEY,
        name    TEXT,
        network TEXT,
        enabled INTEGER DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS logs (
        id        SERIAL PRIMARY KEY,
        timestamp TEXT,
        level     TEXT DEFAULT 'INFO',
        message   TEXT,
        source    TEXT DEFAULT 'system'
    );

    CREATE TABLE IF NOT EXISTS device_history (
        id        SERIAL PRIMARY KEY,
        mac       TEXT,
        status    TEXT,
        timestamp TEXT
    );

    CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password TEXT NOT NULL,
        role     TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS segment_scans (
        id          SERIAL PRIMARY KEY,
        segment_id  INTEGER,
        segment_name TEXT,
        network     TEXT,
        timestamp   TEXT,
        hosts_up    INTEGER DEFAULT 0,
        duration_s  REAL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS device_software (
        id        SERIAL PRIMARY KEY,
        mac       TEXT,
        name      TEXT,
        version   TEXT,
        vendor    TEXT,
        arch      TEXT,
        updated   TEXT
    );

    CREATE TABLE IF NOT EXISTS fortigate_dhcp_history (
        id          SERIAL PRIMARY KEY,
        ip          TEXT,
        mac         TEXT,
        hostname    TEXT,
        owner       TEXT,
        interface   TEXT,
        vci         TEXT,
        reserved    INTEGER DEFAULT 0,
        expire_time TEXT,
        status      TEXT DEFAULT 'active',
        first_seen  TEXT,
        last_seen   TEXT
    );
    """)

    # Agregar columnas si la tabla ya existía sin ellas
    for col in [("owner", "TEXT"), ("reserved", "INTEGER DEFAULT 0"), ("expire_time", "TEXT")]:
        try:
            conn.execute(f"ALTER TABLE fortigate_dhcp_history ADD COLUMN {col[0]} {col[1]}")
            conn.commit()
        except Exception:
            try:
                conn.conn.rollback()
            except Exception:
                pass

    # Índice único para búsquedas rápidas por MAC (la llave real)
    try:
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_dhcp_hist_mac ON fortigate_dhcp_history (mac)")
        conn.commit()
    except Exception:
        try:
            conn.conn.rollback()
        except Exception:
            pass

    res = conn.execute("SELECT COUNT(*) FROM users").fetchone()
    cnt = res['count'] if res and 'count' in res else (res[0] if res else 0)
    if cnt == 0:
        conn.execute("INSERT INTO users (username, password, role) VALUES (%s, %s, %s) ON CONFLICT (username) DO NOTHING", ("admin", "admin", "admin"))

    defaults = {
        "wazuh_url":           "https://localhost:55000",
        "wazuh_user":          "wazuh-wui",
        "wazuh_password":      "MyS3cr37P450r.*-",
        "admin_password":      "admin",
        "itop_url":            "http://localhost:8080/webservices/rest.php",
        "itop_user":           "admin",
        "itop_password":       "admin",
        "itop_org":            "My Company/Department",
        "device_class":        "Server",
        "schedule_type":       "daily",
        "schedule_time":       "02:00",
        "schedule_interval":   "60",
        "app_timezone":        "America/Santiago",
        "sync_software":       "1",
        "sync_in_progress":    "0",
        "last_sync_time":      "",
        "last_sync_status":    "",
        "next_sync_time":      "",
        "fortigate_enabled":   "1",
        "fortigate_url":       "https://10.255.255.10:443",
        "fortigate_token":     "gQGNfQdy93Htgf8HpH1cQxn8myNm36",
        "fortigate_vdom":      "root",
        "zentyal_enabled":     "1",
        "zentyal_host":        "192.168.2.124",
        "zentyal_user":        "cplaza",
        "zentyal_password":    "Jeny9421",
    }
    for k, v in defaults.items():
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?,?)", (k, v))


    conn.commit()
    conn.close()

def get_setting(key, default=""):
    conn = get_db()
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    conn.close()
    return row["value"] if row else default

def set_setting(key, value):
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", (key, value))
    conn.commit()
    conn.close()

# ─────────────────────────────────────────────────────────────────────────────
# LOGGING
# ─────────────────────────────────────────────────────────────────────────────

MAX_LOGS = 600

def log(message, level="INFO", source="system"):
    ts = now_tz().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}][{level}][{source}] {message}", flush=True)
    with LOG_LOCK:
        conn = get_db()
        conn.execute(
            "INSERT INTO logs (timestamp, level, message, source) VALUES (?,?,?,?)",
            (ts, level, message, source)
        )
        conn.execute(
            f"DELETE FROM logs WHERE id NOT IN "
            f"(SELECT id FROM logs ORDER BY id DESC LIMIT {MAX_LOGS})"
        )
        conn.commit()
        conn.close()

# ─────────────────────────────────────────────────────────────────────────────
# HTTP HELPERS
# ─────────────────────────────────────────────────────────────────────────────

_ssl_ctx = ssl.create_default_context()
_ssl_ctx.check_hostname = False
_ssl_ctx.verify_mode = ssl.CERT_NONE

def http_req(url, method="GET", headers=None, body=None, timeout=20):
    try:
        req = urllib.request.Request(
            url, data=body, method=method, headers=headers or {}
        )
        ctx = _ssl_ctx if url.startswith("https") else None
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")
    except Exception as e:
        return 0, str(e)

# ─────────────────────────────────────────────────────────────────────────────
# ─────────────────────────────────────────────────────────────────────────────
# FORTIGATE CLIENT (DHCP Leases Integration)
# ─────────────────────────────────────────────────────────────────────────────

class FortiGateClient:
    def __init__(self, url, token, vdom="root"):
        self.base = url.rstrip("/")
        self.token = token
        self.vdom = vdom

    def validate_connection(self):
        """Single validation query with test limit/params"""
        if not self.token:
            return False, "Token de API no configurado"
        headers = {"Authorization": f"Bearer {self.token}"}
        url = f"{self.base}/api/v2/monitor/system/dhcp/select?vdom={self.vdom}"
        code, text = http_req(url, headers=headers, timeout=10)
        if code == 200:
            return True, "Conexión exitosa"
        elif code == 403:
            return False, "403 Forbidden: Verifica los permisos del Admin Profile o Trusted Hosts en FortiGate"
        elif code == 429:
            return False, "429 Too Many Requests: El FortiGate activó control de tasa. Deshabilita rate-limit en FortiGate"
        else:
            return False, f"Error HTTP {code}: {text[:100]}"

    def get_dhcp_leases(self):
        """Single bulk query for all DHCP leases in 1 API call with pause"""
        if not self.token:
            return []
        # Pausa preventiva antes de la consulta principal
        time.sleep(0.2)
        headers = {"Authorization": f"Bearer {self.token}"}
        url = f"{self.base}/api/v2/monitor/system/dhcp/select?vdom={self.vdom}"
        code, text = http_req(url, headers=headers, timeout=25)
        if code != 200:
            log(f"[-] Error obteniendo DHCP Leases de FortiGate (HTTP {code}): {text[:120]}", level="WARN", source="fortigate")
            return []
        try:
            data = json.loads(text)
            results = data.get("results", [])
            leases = []
            for item in results:
                ip = item.get("ip", "")
                mac = (item.get("mac") or item.get("macaddr") or "").upper()
                hostname = item.get("hostname", "") or item.get("name", "")
                interface = item.get("interface", "") or item.get("intf", "")
                vci = item.get("vci", "")  # vendor class identifier (tipo de dispositivo)
                reserved = 1 if item.get("reserved") else 0
                expire_ts = item.get("expire_time")
                expire_time = ""
                if expire_ts:
                    try:
                        expire_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(expire_ts)))
                    except Exception:
                        expire_time = str(expire_ts)
                if ip and mac:
                    leases.append({
                        "ip": ip,
                        "mac": mac,
                        "hostname": hostname,
                        "interface": interface,
                        "vci": vci,
                        "reserved": reserved,
                        "expire_time": expire_time
                    })
            return leases
        except Exception as e:
            log(f"[-] Excepción procesando JSON de FortiGate: {e}", level="ERROR", source="fortigate")
            return []

def sync_dhcp_history():
    """Realiza una consulta rápida únicamente a FortiGate DHCP y actualiza el historial en la DB"""
    fg_enabled = get_setting("fortigate_enabled", "1") == "1"
    if not fg_enabled:
        return False, "FortiGate no está habilitado en la configuración"
    
    fg_client = FortiGateClient(
        get_setting("fortigate_url"),
        get_setting("fortigate_token"),
        get_setting("fortigate_vdom", "root")
    )
    valid, msg = fg_client.validate_connection()
    if not valid:
        return False, f"Error de conexión con FortiGate: {msg}"
    
    leases = fg_client.get_dhcp_leases()
    now_ts = time.strftime("%Y-%m-%d %H:%M:%S")
    active_macs = set()
    hist_conn = get_db()
    
    # Mapeo MAC -> owner desde la tabla de dispositivos y Zentyal RADIUS si está disponible
    dev_rows = hist_conn.execute("SELECT mac, owner FROM devices WHERE owner IS NOT NULL AND owner != ''").fetchall()
    owner_map = {r["mac"]: r["owner"] for r in dev_rows}

    zen_enabled = get_setting("zentyal_enabled", "1") == "1"
    if zen_enabled:
        zen_client = ZentyalRadiusClient(
            get_setting("zentyal_host", "192.168.2.124"),
            get_setting("zentyal_user", "cplaza"),
            get_setting("zentyal_password", "Jeny9421")
        )
        zen_map = zen_client.get_user_mac_mappings()
        owner_map.update(zen_map)

    for lease in leases:
        ip          = lease["ip"]
        mac         = lease["mac"]
        host        = lease.get("hostname", "")
        intf        = lease.get("interface", "")
        vci         = lease.get("vci", "")
        reserved    = lease.get("reserved", 0)
        expire_time = lease.get("expire_time", "")
        owner       = owner_map.get(mac, "")
        active_macs.add(mac)
        existing = hist_conn.execute(
            "SELECT id, owner FROM fortigate_dhcp_history WHERE mac=?", (mac,)
        ).fetchone()
        if existing:
            # Mantener owner existente si no tenemos uno nuevo
            existing_owner = existing["owner"] if isinstance(existing, dict) and "owner" in existing else (existing[1] if len(existing)>1 else "")
            final_owner = owner or existing_owner or ""
            hist_conn.execute(
                """UPDATE fortigate_dhcp_history
                   SET ip=?, hostname=?, owner=?, interface=?, vci=?, reserved=?, expire_time=?, status='active', last_seen=?
                   WHERE mac=?""",
                (ip, host, final_owner, intf, vci, reserved, expire_time, now_ts, mac)
            )
        else:
            hist_conn.execute(
                """INSERT INTO fortigate_dhcp_history
                   (ip, mac, hostname, owner, interface, vci, reserved, expire_time, status, first_seen, last_seen)
                   VALUES (?,?,?,?,?,?,?,?,'active',?,?)""",
                (ip, mac, host, owner, intf, vci, reserved, expire_time, now_ts, now_ts)
            )
    if active_macs:
        placeholders = ",".join(["?"] * len(active_macs))
        hist_conn.execute(
            f"UPDATE fortigate_dhcp_history SET status='expired' WHERE mac NOT IN ({placeholders})",
            list(active_macs)
        )
    hist_conn.commit()
    hist_conn.close()
    return True, f"{len(leases)} concesiones DHCP obtenidas y actualizadas"

# ─────────────────────────────────────────────────────────────────────────────
# ZENTYAL RADIUS CLIENT (802.1X VLAN Log Integration)
# ─────────────────────────────────────────────────────────────────────────────

class ZentyalRadiusClient:
    def __init__(self, host, user, password):
        self.host = host
        self.user = user
        self.password = password

    def get_user_mac_mappings(self):
        """Connects via SSH, reads /var/log/contenedores/radius-vlan.log and returns mac -> user map"""
        if not self.host or not self.user or not self.password:
            return {}
        try:
            cmd = (
                f"sshpass -p '{self.password}' ssh -o StrictHostKeyChecking=no -o ConnectTimeout=8 "
                f"{self.user}@{self.host} 'echo {self.password} | sudo -S tail -n 2000 /var/log/contenedores/radius-vlan.log 2>/dev/null'"
            )
            proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, err = proc.communicate(timeout=15)
            if proc.returncode != 0:
                log(f"[-] Error obteniendo logs RADIUS de Zentyal: {err.decode()[:120]}", level="WARN", source="zentyal")
                return {}
            
            lines = out.decode("utf-8", errors="replace").splitlines()
            mac_user_map = {}
            # Format: 2026-08-17-14.04.25.863890 - User: frodriguez - VLAN: 103 - NAS-IP: 172.27.201.242 - MAC: 70-68-71-98-18-92
            for line in lines:
                if "User:" in line and "MAC:" in line:
                    try:
                        parts = line.split(" - ")
                        username = ""
                        mac_raw = ""
                        for part in parts:
                            part = part.strip()
                            if part.startswith("User:"):
                                username = part.replace("User:", "").strip()
                            elif part.startswith("MAC:"):
                                mac_raw = part.replace("MAC:", "").strip()
                        if username and mac_raw:
                            # Normalize MAC to AA:BB:CC:DD:EE:FF
                            mac_formatted = mac_raw.replace("-", ":").upper()
                            mac_user_map[mac_formatted] = username
                    except Exception:
                        continue
            return mac_user_map
        except Exception as e:
            log(f"[-] Excepción leyendo logs RADIUS de Zentyal: {e}", level="ERROR", source="zentyal")
            return {}

# ─────────────────────────────────────────────────────────────────────────────
# WAZUH CLIENT
# ─────────────────────────────────────────────────────────────────────────────



class WazuhClient:
    def __init__(self, url, user, password):
        self.base = url.rstrip("/")
        self.user = user
        self.password = password
        self.token = None

    def authenticate(self):
        creds = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        code, text = http_req(
            f"{self.base}/security/user/authenticate",
            headers={"Authorization": f"Basic {creds}"}
        )
        if code == 200:
            self.token = json.loads(text).get("data", {}).get("token")
        if self.token:
            log("[+] Autenticado en Wazuh correctamente.", source="wazuh")
            return True
        log(f"[-] Error autenticación Wazuh (HTTP {code}): {text[:120]}", level="ERROR", source="wazuh")
        return False

    def _get(self, endpoint):
        if not self.token:
            return None
        code, text = http_req(
            f"{self.base}{endpoint}",
            headers={"Authorization": f"Bearer {self.token}"}
        )
        return json.loads(text) if code == 200 else None

    def get_agents(self):
        res = self._get("/agents?limit=500&select=id,name,status,ip")
        if not res:
            return []
        items = res.get("data", {}).get("affected_items", [])
        return [a for a in items if a.get("status") == "active" or a.get("id") == "000"]

    def get_hardware(self, agent_id):
        res = self._get(f"/syscollector/{agent_id}/hardware")
        if res:
            items = res.get("data", {}).get("affected_items", [])
            return items[0] if items else None
        return None

    def get_os(self, agent_id):
        res = self._get(f"/syscollector/{agent_id}/os")
        if res:
            items = res.get("data", {}).get("affected_items", [])
            return items[0] if items else None
        return None

    def get_packages(self, agent_id):
        res = self._get(f"/syscollector/{agent_id}/packages?limit=2000")
        if res:
            return res.get("data", {}).get("affected_items", [])
        return []

    def get_netiface(self, agent_id):
        res = self._get(f"/syscollector/{agent_id}/netiface")
        if res:
            return res.get("data", {}).get("affected_items", [])
        return []

# ─────────────────────────────────────────────────────────────────────────────
# iTop API
# ─────────────────────────────────────────────────────────────────────────────

def call_itop(operation, class_name, fields=None, key_query=None):
    url      = get_setting("itop_url")
    user     = get_setting("itop_user")
    password = get_setting("itop_password")

    payload = {"operation": operation, "class": class_name}
    if fields is not None:
        payload["fields"] = fields
    if key_query is not None:
        payload["key"] = key_query
    if operation in ("core/create", "core/update"):
        payload["comment"] = "Netsync"

    body = urllib.parse.urlencode({
        "version":  "1.3",
        "auth_user": user,
        "auth_pwd":  password,
        "json_data": json.dumps(payload)
    }).encode("utf-8")

    code, text = http_req(url, method="POST",
                          headers={"Content-Type": "application/x-www-form-urlencoded"},
                          body=body)
    if code == 200:
        res = json.loads(text)
        if res.get("code") == 0:
            return res
        log(f"[-] iTop code={res.get('code')}: {res.get('message','')[:120]}", level="WARN", source="itop")
    else:
        log(f"[-] iTop HTTP {code}", level="ERROR", source="itop")
    return None

def get_org_id(org_name):
    res = call_itop("core/get", "Organization",
                    key_query=f"SELECT Organization WHERE name = '{org_name}'")
    if res and res.get("objects"):
        return int(list(res["objects"].keys())[0].split("::")[1])
    # Fallback: first org
    res = call_itop("core/get", "Organization", key_query="SELECT Organization")
    if res and res.get("objects"):
        k = list(res["objects"].keys())[0]
        log(f"[*] iTop: usando org '{res['objects'][k]['fields'].get('name')}'", source="itop")
        return int(k.split("::")[1])
    return 1

def get_or_create(class_name, match_fields, create_fields=None):
    """Returns object id, creating if needed."""
    oql = " AND ".join(
        f"{k} = '{v}'" for k, v in match_fields.items() if v
    )
    res = call_itop("core/get", class_name,
                    key_query=f"SELECT {class_name} WHERE {oql}")
    if res and res.get("objects"):
        return int(list(res["objects"].keys())[0].split("::")[1])
    rc = call_itop("core/create", class_name, fields=create_fields or match_fields)
    if rc and rc.get("objects"):
        return int(list(rc["objects"].keys())[0].split("::")[1])
    return None

def resolve_os(os_name, os_version):
    """Return (osfamily_id, osversion_id)"""
    lower = (os_name or "").lower()
    if "ubuntu" in lower:      family = "Ubuntu"
    elif "debian" in lower:    family = "Debian"
    elif "centos" in lower or "alma" in lower or "rhel" in lower or "redhat" in lower:
                               family = "Red Hat"
    elif "windows" in lower:   family = "Windows"
    elif "suse" in lower:      family = "SuSE"
    else:                      family = os_name or "Unknown"

    fam_id = get_or_create("OSFamily", {"name": family})
    ver_id = None
    if fam_id and os_version:
        ver_name = os_version.split("-")[0]
        ver_id = get_or_create(
            "OSVersion",
            {"name": ver_name, "osfamily_id": str(fam_id)},
            create_fields={"name": ver_name, "osfamily_id": fam_id}
        )
    return fam_id, ver_id

def mac_reconcile(mac, name, ip, org_id, device_class, extra_fields=None):
    """
    Core reconciliation function.
    Searches iTop IPInterface by MAC address (master key).
    Returns (server_id, interface_id, is_new).
    """
    server_id = None
    iface_id  = None
    is_new    = False

    # ── Step 1: Search by MAC ────────────────────────────────────────────────
    if mac:
        mac_clean = mac.upper()
        res = call_itop("core/get", "IPInterface",
                        key_query=f"SELECT IPInterface WHERE macaddress = '{mac_clean}'")
        if res and res.get("objects"):
            k = list(res["objects"].keys())[0]
            iface_fields = res["objects"][k]["fields"]
            iface_id  = int(k.split("::")[1])
            raw_ci    = iface_fields.get("connectableci_id")
            if raw_ci:
                server_id = int(raw_ci)
            log(f"    [+] Encontrado por MAC {mac_clean} → CI ID: {server_id}", source="itop")

    # ── Step 2: Fallback search by name (only if no MAC match) ───────────────
    if not server_id:
        res2 = call_itop("core/get", device_class,
                         key_query=f"SELECT {device_class} WHERE name = '{name}'")
        if res2 and res2.get("objects"):
            k = list(res2["objects"].keys())[0]
            server_id = int(k.split("::")[1])
            log(f"    [+] Encontrado por nombre '{name}' → CI ID: {server_id}", source="itop")

    # ── Step 3: Build server fields ──────────────────────────────────────────
    srv_fields = {
        "name":         name,
        "org_id":       org_id,
        "description":  f"Sincronizado por Netsync el {now_tz().strftime('%Y-%m-%d %H:%M:%S')}."
    }
    if extra_fields:
        srv_fields.update(extra_fields)

    # ── Step 4: Create or update server ─────────────────────────────────────
    if server_id:
        call_itop("core/update", device_class, fields=srv_fields, key_query=server_id)
        log(f"    [✓] '{name}' actualizado en iTop (ID: {server_id}).", source="itop")
    else:
        rc = call_itop("core/create", device_class, fields=srv_fields)
        if rc and rc.get("objects"):
            k = list(rc["objects"].keys())[0]
            server_id = int(k.split("::")[1])
            is_new = True
            log(f"    [✓] '{name}' creado en iTop (ID: {server_id}).", source="itop")

    # ── Step 5: Create or update IPInterface ─────────────────────────────────
    if server_id and mac:
        iface_class = "LogicalInterface" if device_class == "VirtualMachine" else "PhysicalInterface"
        iface_flds = {
            "name":             f"NIC-{mac.replace(':','').upper()}",
            "macaddress":       mac.upper(),
            "connectableci_id": server_id
        }
        if iface_id:
            call_itop("core/update", iface_class, fields=iface_flds, key_query=iface_id)
        else:
            ri = call_itop("core/create", iface_class, fields=iface_flds)
            if ri and ri.get("objects"):
                ik = list(ri["objects"].keys())[0]
                iface_id = int(ik.split("::")[1])

    return server_id, iface_id, is_new

# ─────────────────────────────────────────────────────────────────────────────
# SOFTWARE SYNC
# ─────────────────────────────────────────────────────────────────────────────

SOFT_KEYWORDS = [
    "python","java","node","nginx","apache","mysql","postgres","redis","docker",
    "git","ssh","wazuh","osquery","elastic","kibana","logstash","mongodb","tomcat",
    "php","ruby","perl","openssl","curl","wget","bash","vim","nano","htop","nmap",
    "ansible","puppet","chef","terraform","kubectl","helm","grafana","prometheus"
]

def sync_software(server_id, packages, org_id):
    synced = 0
    interesting = [p for p in packages
                   if any(k in (p.get("name") or "").lower() for k in SOFT_KEYWORDS)]
    total_pkgs = len(interesting[:150])
    
    for idx, pkg in enumerate(interesting[:150]):
        global _sync_cancel_requested
        if _sync_cancel_requested:
            log("[!] Sincronización de software cancelada por el usuario.", level="WARN", source="itop")
            break
        name    = (pkg.get("name") or "").strip()
        version = (pkg.get("version") or "").strip()
        vendor  = (pkg.get("vendor") or pkg.get("architecture") or "Unknown").strip() or "Unknown"
        if not name:
            continue
        soft_id = get_or_create(
            "Software",
            {"name": name, "version": version},
            create_fields={"name": name, "version": version, "vendor": vendor}
        )
        if not soft_id:
            continue
        res = call_itop("core/get", "OtherSoftware",
                        key_query=f"SELECT OtherSoftware WHERE system_id={server_id} AND software_id={soft_id}")
        if not (res and res.get("objects")):
            call_itop("core/create", "OtherSoftware",
                      fields={"name": f"{name} {version}".strip(), "system_id": server_id, "software_id": soft_id, "org_id": org_id})
            synced += 1
        
        # Pausa progresiva para no sobrecargar el servidor web/base de datos de iTop
        time.sleep(0.15)
        
        # Informar el avance cada 25 paquetes
        if (idx + 1) % 25 == 0 or (idx + 1) == total_pkgs:
            log(f"      [~] Progreso Software en iTop: {idx+1}/{total_pkgs} paquetes procesados...", source="itop")
            
    return synced

# ─────────────────────────────────────────────────────────────────────────────
# NMAP SCAN
# ─────────────────────────────────────────────────────────────────────────────

def get_arp_table():
    arp_map = {}
    try:
        with open("/proc/net/arp", "r") as f:
            lines = f.readlines()
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 4:
                ip = parts[0]
                mac = parts[3].upper()
                if mac and mac != "00:00:00:00:00:00":
                    arp_map[ip] = mac
    except Exception as e:
        log(f"[-] Error al leer tabla ARP: {e}", level="WARN")
    return arp_map

def nmap_scan(network):
    """Returns list of {ip, mac, hostname, vendor} for hosts that are up."""
    import ipaddress
    arp_map = get_arp_table()
    hosts = []

    # ── Validación: rechazar rangos inválidos / loopback / link-local ────────
    try:
        net_obj = ipaddress.ip_network(network.split("/")[0] if "/" in network else network, strict=False)
        net_addr = str(net_obj)
        if net_obj.is_loopback:
            log(f"[⚠] Red '{network}' es rango LOOPBACK (127.x.x.x). Escaneo OMITIDO.", level="WARN", source="nmap")
            log(f"    → Corrige el segmento en Configuración (¿quisiste decir 172.27.x.x?)", level="WARN", source="nmap")
            return []
        if net_obj.is_link_local:
            log(f"[⚠] Red '{network}' es rango link-local (169.254.x.x). Escaneo OMITIDO.", level="WARN", source="nmap")
            return []
        if net_obj.is_multicast:
            log(f"[⚠] Red '{network}' es rango multicast. Escaneo OMITIDO.", level="WARN", source="nmap")
            return []
    except Exception:
        pass  # Si falla la validación, continúa y deja que nmap lo maneje

    # Intentar expandir el CIDR en una lista de IPs individuales
    all_ips = []
    try:
        if "/" in network:
            net = ipaddress.ip_network(network, strict=False)
            all_ips = [str(ip) for ip in net.hosts()]
        else:
            all_ips = [network]
    except Exception as e:
        log(f"[-] Red o IP inválida '{network}': {e}", level="ERROR", source="nmap")
        all_ips = [network]

    total_ips = len(all_ips)
    if total_ips == 0:
        return []


    # Si es una sola IP o un rango muy pequeño, escanear directamente
    if total_ips <= 4:
        try:
            proc = subprocess.Popen(
                ["nmap", "-sn", "-oX", "-", network],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            out, err = proc.communicate(timeout=60)
            if proc.returncode != 0:
                log(f"[-] Nmap error en {network}: {err.decode()[:200]}", level="ERROR", source="nmap")
                return []
            root = ET.fromstring(out.decode("utf-8", errors="replace"))
            for host in root.findall("host"):
                status = host.find("status")
                if status is None or status.get("state") != "up":
                    continue
                ip = mac = vendor = hostname = ""
                for addr in host.findall("address"):
                    t = addr.get("addrtype")
                    if t == "ipv4":
                        ip = addr.get("addr", "")
                    elif t == "mac":
                        mac    = addr.get("addr", "")
                        vendor = addr.get("vendor", "")
                if ip and not mac:
                    mac = arp_map.get(ip, "")
                hn_el = host.find("hostnames")
                if hn_el is not None:
                    h = hn_el.find("hostname")
                    if h is not None:
                        hostname = h.get("name", "")
                if ip:
                    hosts.append({"ip": ip, "mac": mac, "hostname": hostname, "vendor": vendor})
            return hosts
        except Exception as e:
            log(f"[-] Nmap excepción: {e}", level="ERROR", source="nmap")
            return []

    # Escaneo por lotes (suave para no saturar CPU/Red)
    batch_size = 32
    batches = [all_ips[i:i + batch_size] for i in range(0, total_ips, batch_size)]
    total_batches = len(batches)
    
    log(f"[*] Escaneando red '{network}' en {total_batches} lotes de {batch_size} IPs...", source="nmap")
    
    for idx, batch in enumerate(batches):
        global _sync_cancel_requested
        if _sync_cancel_requested:
            log("[!] Escaneo Nmap cancelado por el usuario.", level="WARN", source="nmap")
            break

        # IP range label for this batch
        ip_range_label = f"{batch[0]} – {batch[-1]}" if len(batch) > 1 else batch[0]

        try:
            proc = subprocess.Popen(
                ["nmap", "-sn", "-oX", "-"] + batch,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            out, err = proc.communicate(timeout=45)
            if proc.returncode != 0:
                log(f"    [-] Lote {idx+1}/{total_batches} [{ip_range_label}] — error nmap: {err.decode()[:120]}", level="ERROR", source="nmap")
                continue

            root = ET.fromstring(out.decode("utf-8", errors="replace"))
            batch_found = []
            for host in root.findall("host"):
                status = host.find("status")
                if status is None or status.get("state") != "up":
                    continue
                ip = mac = vendor = hostname = ""
                for addr in host.findall("address"):
                    t = addr.get("addrtype")
                    if t == "ipv4":
                        ip = addr.get("addr", "")
                    elif t == "mac":
                        mac    = addr.get("addr", "")
                        vendor = addr.get("vendor", "")
                if ip and not mac:
                    mac = arp_map.get(ip, "")
                hn_el = host.find("hostnames")
                if hn_el is not None:
                    h = hn_el.find("hostname")
                    if h is not None:
                        hostname = h.get("name", "")
                if ip:
                    hosts.append({"ip": ip, "mac": mac, "hostname": hostname, "vendor": vendor})
                    batch_found.append(ip)

        except subprocess.TimeoutExpired:
            log(f"    [-] Lote {idx+1}/{total_batches} [{ip_range_label}] — timeout.", level="WARN", source="nmap")
            batch_found = []
        except Exception as e:
            log(f"    [-] Lote {idx+1}/{total_batches} [{ip_range_label}] — excepción: {e}", level="ERROR", source="nmap")
            batch_found = []

        progress_pct = int(((idx + 1) / total_batches) * 100)
        remaining    = total_batches - (idx + 1)
        est_remaining_s = remaining * 2.5

        if batch_found:
            found_str = ", ".join(batch_found)
            log(f"    [✓] Lote {idx+1}/{total_batches} ({progress_pct}%) [{ip_range_label}] — {len(batch_found)} host(s): {found_str}. Quedan ~{int(est_remaining_s)}s.", source="nmap")
        else:
            log(f"    [·] Lote {idx+1}/{total_batches} ({progress_pct}%) [{ip_range_label}] — sin respuesta. Quedan ~{int(est_remaining_s)}s.", source="nmap")

        # Pausa suave para evitar saturación de red o pico de CPU
        time.sleep(0.5)

    return hosts


# ─────────────────────────────────────────────────────────────────────────────
# UPSERT DEVICE IN LOCAL DB
# ─────────────────────────────────────────────────────────────────────────────

def upsert_device(mac, ip, hostname, source, wazuh_agent_id=None,
                  itop_ci_id=None, itop_interface_id=None, vendor=None,
                  os_name=None, cpu_info=None, ram_mb=None, owner=None):
    ts  = now_tz().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db()
    existing = conn.execute("SELECT source FROM devices WHERE mac=?", (mac,)).fetchone()
    if existing:
        cur_src = existing["source"]
        new_src = "both" if (
            (cur_src == "nmap"  and source == "wazuh") or
            (cur_src == "wazuh" and source == "nmap")  or
            cur_src == "both"
        ) else source
        conn.execute("""
            UPDATE devices SET
                ip=COALESCE(?,ip), hostname=COALESCE(?,hostname),
                source=?, wazuh_agent_id=COALESCE(?,wazuh_agent_id),
                itop_ci_id=COALESCE(?,itop_ci_id),
                itop_interface_id=COALESCE(?,itop_interface_id),
                last_seen=?, status='online',
                vendor=COALESCE(?,vendor),
                os_name=COALESCE(?,os_name),
                cpu_info=COALESCE(?,cpu_info),
                ram_mb=COALESCE(?,ram_mb),
                owner=CASE WHEN ? IS NOT NULL AND ? != '' THEN ? ELSE owner END
            WHERE mac=?
        """, (ip, hostname, new_src, wazuh_agent_id, itop_ci_id, itop_interface_id,
              ts, vendor, os_name, cpu_info, ram_mb, owner, owner, owner, mac))

    else:
        conn.execute("""
            INSERT INTO devices
                (mac, ip, hostname, source, wazuh_agent_id, itop_ci_id, itop_interface_id,
                 last_seen, status, vendor, os_name, cpu_info, ram_mb, owner)
            VALUES (?,?,?,?,?,?,?,?,  'online',?,?,?,?,?)
        """, (mac, ip, hostname, source, wazuh_agent_id, itop_ci_id, itop_interface_id,
              ts, vendor, os_name, cpu_info, ram_mb, owner))
    conn.commit()
    conn.close()


def upsert_software(mac, packages):
    """Replace software list for a device from Wazuh packages."""
    if not mac or not packages:
        return 0
    ts = now_tz().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_db()
    conn.execute("DELETE FROM device_software WHERE mac=?", (mac,))
    count = 0
    for pkg in packages:
        name    = pkg.get("name", "").strip()
        version = pkg.get("version", "").strip()
        vendor  = pkg.get("vendor", "").strip()
        arch    = pkg.get("architecture", "").strip()
        if not name:
            continue
        conn.execute(
            "INSERT INTO device_software (mac, name, version, vendor, arch, updated) VALUES (?,?,?,?,?,?)",
            (mac, name, version, vendor, arch, ts)
        )
        count += 1
    conn.commit()
    conn.close()
    return count

# ─────────────────────────────────────────────────────────────────────────────
# MAIN SYNC (Wazuh + Nmap unified)
# ─────────────────────────────────────────────────────────────────────────────


def run_sync():
    global _sync_running, _sync_cancel_requested
    if _sync_running:
        log("[!] Sync ya en curso, saltando.", level="WARN")
        return
    _sync_running = True
    _sync_cancel_requested = False
    set_setting("sync_in_progress", "1")

    try:
        log("━" * 60, source="system")
        log("  Netsync — Inicio de ciclo de sincronización    ", source="system")
        log("━" * 60, source="system")

        device_class = get_setting("device_class", "Server")
        org_id       = get_org_id(get_setting("itop_org"))
        do_software  = get_setting("sync_software", "1") == "1"

        # ╔══════════════════════════════════════════════════════════╗
        # ║  FASE 0 — FortiGate DHCP Leases (Enriquecimiento MAC/IP) ║
        # ╚══════════════════════════════════════════════════════════╝
        fg_enabled = get_setting("fortigate_enabled", "1") == "1"
        fg_map = {}  # ip -> {mac, hostname}
        if fg_enabled:
            log("", source="system")
            log("▶ FASE 0: FortiGate DHCP Leases (MAC & Hostname real)", source="fortigate")
            log("─" * 55, source="fortigate")
            fg_client = FortiGateClient(
                get_setting("fortigate_url"),
                get_setting("fortigate_token"),
                get_setting("fortigate_vdom", "root")
            )
            # 1. Consulta única de validación
            valid, msg = fg_client.validate_connection()
            if valid:
                log(f"[+] Conexión a FortiGate validada correctamente.", source="fortigate")
                # 2. Consulta única para obtener el total de la tabla en 1 sola llamada (con pausa de 0.2s)
                time.sleep(0.2)
                leases = fg_client.get_dhcp_leases()
                log(f"[+] {len(leases)} concesiones DHCP obtenidas de FortiGate en consulta masiva.", source="fortigate")

                # 3. Persistir historial DHCP (nunca borrar, solo actualizar/agregar)
                now_ts = time.strftime("%Y-%m-%d %H:%M:%S")
                active_macs = set()
                hist_conn = get_db()
                for lease in leases:
                    ip   = lease["ip"]
                    mac  = lease["mac"]
                    host = lease.get("hostname", "")
                    intf = lease.get("interface", "")
                    vci  = lease.get("vci", "")
                    active_macs.add(mac)
                    existing = hist_conn.execute(
                        "SELECT id FROM fortigate_dhcp_history WHERE mac=?", (mac,)
                    ).fetchone()
                    if existing:
                        hist_conn.execute(
                            """UPDATE fortigate_dhcp_history
                               SET ip=?, hostname=?, interface=?, vci=?, status='active', last_seen=?
                               WHERE mac=?""",
                            (ip, host, intf, vci, now_ts, mac)
                        )
                    else:
                        hist_conn.execute(
                            """INSERT INTO fortigate_dhcp_history
                               (ip, mac, hostname, interface, vci, status, first_seen, last_seen)
                               VALUES (?,?,?,?,?,'active',?,?)""",
                            (ip, mac, host, intf, vci, now_ts, now_ts)
                        )
                # Marcar como expiradas las MACs que ya no aparecen en esta consulta
                if active_macs:
                    placeholders = ",".join(["?"] * len(active_macs))
                    hist_conn.execute(
                        f"UPDATE fortigate_dhcp_history SET status='expired' WHERE mac NOT IN ({placeholders})",
                        list(active_macs)
                    )
                hist_conn.commit()
                hist_conn.close()
                log(f"[+] Historial DHCP actualizado: {len(leases)} activos persistidos.", source="fortigate")

                for lease in leases:
                    fg_map[lease["ip"]] = {
                        "mac": lease["mac"],
                        "hostname": lease["hostname"]
                    }
            else:
                log(f"[-] FortiGate omitido: {msg}", level="WARN", source="fortigate")

        # ╔══════════════════════════════════════════════════════════╗
        # ║  FASE 0.5 — Zentyal RADIUS 802.1X (Mapeo MAC -> Usuario) ║
        # ╚══════════════════════════════════════════════════════════╝
        zen_enabled = get_setting("zentyal_enabled", "1") == "1"
        zen_map = {}  # mac -> username
        if zen_enabled:
            log("", source="system")
            log("▶ FASE 0.5: Zentyal RADIUS 802.1X (Mapeo MAC -> Usuario)", source="zentyal")
            log("─" * 55, source="zentyal")
            zen_client = ZentyalRadiusClient(
                get_setting("zentyal_host", "192.168.2.124"),
                get_setting("zentyal_user", "cplaza"),
                get_setting("zentyal_password", "Jeny9421")
            )
            zen_map = zen_client.get_user_mac_mappings()
            if zen_map:
                log(f"[+] {len(zen_map)} mapeos de usuario RADIUS 802.1X obtenidos desde Zentyal (/var/log/contenedores/radius-vlan.log).", source="zentyal")
            else:
                log("[-] No se obtuvieron mapeos RADIUS de Zentyal.", level="WARN", source="zentyal")

        # ╔══════════════════════════════════════════════════════════╗
        # ║  FASE 1 — Agentes Wazuh (inventario completo)           ║
        # ╚══════════════════════════════════════════════════════════╝

        log("", source="system")
        log("▶ FASE 1: Agentes Wazuh (hardware · OS · software)", source="wazuh")
        log("─" * 55, source="wazuh")


        wazuh = WazuhClient(
            get_setting("wazuh_url"),
            get_setting("wazuh_user"),
            get_setting("wazuh_password")
        )
        wazuh_count = 0

        if wazuh.authenticate():
            agents = wazuh.get_agents()
            log(f"[+] {len(agents)} agentes activos encontrados.", source="wazuh")

            total_agents = len(agents)
            for idx, agent in enumerate(agents):
                if _sync_cancel_requested:
                    log("[!] Sincronización cancelada por el usuario. Deteniendo Fase 1.", level="WARN", source="wazuh")
                    break
                aid   = agent.get("id")
                aname = agent.get("name", "")
                aip   = agent.get("ip", "")
                progress_pct = int(((idx + 1) / total_agents) * 100)
                log(f"\n[→] [{idx+1}/{total_agents}] Sincronizando '{aname}' (ID: {aid}, IP: {aip}) - {progress_pct}% completado...", source="wazuh")

                # Get primary MAC and RADIUS owner from network interfaces
                ifaces  = wazuh.get_netiface(aid)
                primary_mac = ""
                rad_owner   = None
                for iface in ifaces:
                    m = (iface.get("mac") or "").upper()
                    if m and m not in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF", ""):
                        if not primary_mac:
                            primary_mac = m
                        if not rad_owner and m in zen_map:
                            rad_owner = zen_map[m]
                if not primary_mac:
                    log(f"    [!] Sin MAC detectada, se usará nombre como fallback.", level="WARN", source="wazuh")


                # Hardware
                hw     = wazuh.get_hardware(aid)
                os_inf = wazuh.get_os(aid)
                pkgs   = wazuh.get_packages(aid) if do_software else []

                # Build iTop extra fields
                extra     = {}
                cpu_str   = ""
                ram_str   = ""
                os_str    = ""

                if hw:
                    cpu   = hw.get("cpu", {})
                    cname = cpu.get("name", "")
                    ccores= cpu.get("cores", "")
                    cmhz  = cpu.get("mhz", "")
                    cpu_str = f"{cname} ({ccores}c {cmhz}MHz)" if cname else ""
                    if cpu_str:
                        extra["cpu"] = cpu_str
                    rtotal = (hw.get("ram") or {}).get("total")
                    if rtotal:
                        try:
                            ram_str = str(int(int(rtotal) / 1024))
                            extra["ram"] = ram_str
                        except Exception:
                            pass

                if os_inf:
                    os_name = os_inf.get("name", "")
                    os_ver  = os_inf.get("version", "")
                    os_str  = f"{os_name} {os_ver}".strip()
                    fam_id, ver_id = resolve_os(os_name, os_ver)
                    if fam_id:
                        extra["osfamily_id"]  = fam_id
                    if ver_id:
                        extra["osversion_id"] = ver_id

                # Reconcile with iTop
                srv_id, iface_id, is_new = mac_reconcile(
                    primary_mac, aname, aip, org_id, device_class, extra
                )

                # Software sync
                soft_c = 0
                if do_software and srv_id and pkgs:
                    soft_c = sync_software(srv_id, pkgs, org_id)
                    if soft_c:
                        log(f"    [+] {soft_c} paquetes de software sincronizados.", source="wazuh")

                # Local DB
                if rad_owner:
                    log(f"    [+] {aname} ({primary_mac}): usuario RADIUS 802.1X asociado → {rad_owner}", source="zentyal")
                upsert_device(

                    mac             = primary_mac or f"wazuh-{aid}",
                    ip              = aip,
                    hostname        = aname,
                    source          = "wazuh",
                    wazuh_agent_id  = aid,
                    itop_ci_id      = srv_id,
                    itop_interface_id=iface_id,
                    os_name         = os_str or None,
                    cpu_info        = cpu_str or None,
                    ram_mb          = ram_str or None,
                    owner           = rad_owner
                )

                # Save software locally
                dev_mac = primary_mac or f"wazuh-{aid}"
                if do_software and pkgs:
                    sw_count = upsert_software(dev_mac, pkgs)
                    log(f"    [+] {sw_count} paquetes guardados localmente.", source="wazuh")
                # Log history checkpoint
                hist_mac = primary_mac or f"wazuh-{aid}"
                conn = get_db()
                conn.execute(
                    "INSERT INTO device_history (mac, status, timestamp) VALUES (?, ?, ?)",
                    (hist_mac, "online", now_tz().strftime("%Y-%m-%d %H:%M:%S"))
                )
                conn.commit()
                conn.close()
                wazuh_count += 1
                time.sleep(0.5)

        log(f"\n[✓] Fase 1 completada: {wazuh_count} agentes procesados.", source="wazuh")

        # ╔══════════════════════════════════════════════════════════╗
        # ║  FASE 2 — Descubrimiento Nmap (equipos sin agente)      ║
        # ╚══════════════════════════════════════════════════════════╝
        log("", source="system")
        log("▶ FASE 2: Descubrimiento Nmap (sin agente)", source="nmap")
        log("─" * 55, source="nmap")

        conn     = get_db()
        segments = conn.execute("SELECT * FROM segments WHERE enabled=1").fetchall()
        conn.close()

        if not segments:
            log("[!] No hay segmentos de red configurados. Agrega redes en la pestaña Configuración.", level="WARN", source="nmap")

        nmap_new = nmap_upd = nmap_off = 0

        for seg in segments:
            if _sync_cancel_requested:
                log("[!] Sincronización cancelada por el usuario. Deteniendo Fase 2.", level="WARN", source="nmap")
                break
            net   = seg["network"]
            sname = seg["name"]
            seg_id = seg["id"]
            log(f"\n[→] Escaneando segmento '{sname}' ({net})...", source="nmap")

            t_scan_start = now_tz()
            hosts = nmap_scan(net)
            t_scan_end = now_tz()
            disc_ips = {h["ip"] for h in hosts}
            duration_s = (t_scan_end - t_scan_start).total_seconds()
            log(f"    [+] {len(hosts)} hosts activos encontrados.", source="nmap")

            # Persist scan result for this segment
            conn_sr = get_db()
            conn_sr.execute(
                "INSERT INTO segment_scans (segment_id, segment_name, network, timestamp, hosts_up, duration_s) VALUES (?,?,?,?,?,?)",
                (seg_id, sname, net, t_scan_start.strftime("%Y-%m-%d %H:%M:%S"), len(hosts), round(duration_s, 1))
            )
            # Keep only last 30 scan records per segment
            conn_sr.execute(
                "DELETE FROM segment_scans WHERE segment_id=? AND id NOT IN (SELECT id FROM segment_scans WHERE segment_id=? ORDER BY id DESC LIMIT 30)",
                (seg_id, seg_id)
            )
            conn_sr.commit()
            conn_sr.close()

            for h in hosts:
                ip       = h["ip"]
                mac      = h["mac"].upper() if h["mac"] else ""
                hostname = h["hostname"]
                vendor   = h["vendor"]

                # Si FortiGate conoce esta IP por DHCP, usar su MAC y Hostname real
                fg_info = fg_map.get(ip, {})
                if fg_info.get("mac"):
                    mac = fg_info["mac"]
                    vendor = vendor or "FortiGate DHCP Lease"
                    log(f"    [+] {ip}: enriquecido desde FortiGate DHCP → MAC real {mac}", source="nmap")
                if fg_info.get("hostname") and not hostname:
                    hostname = fg_info["hostname"]

                # Sin MAC ARP visible ni en FortiGate: generar MAC sintética basada en IP para redes remotas
                if not mac:
                    parts = ip.split(".")
                    if len(parts) == 4:
                        mac = "02:00:{:02X}:{:02X}:{:02X}:{:02X}".format(
                            int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
                        )
                        vendor = vendor or "(Sin MAC física — subred remota)"
                        log(f"    [~] {ip}: sin MAC ARP visible → usando MAC sintética {mac}", source="nmap")
                    else:
                        continue


                # Log history checkpoint
                conn = get_db()
                conn.execute(
                    "INSERT INTO device_history (mac, status, timestamp) VALUES (?, ?, ?)",
                    (mac, "online", now_tz().strftime("%Y-%m-%d %H:%M:%S"))
                )
                conn.commit()
                conn.close()

                # If already managed by Wazuh → just update IP if changed
                conn = get_db()
                existing = conn.execute(
                    "SELECT source, ip, alias FROM devices WHERE mac=?", (mac,)
                ).fetchone()
                conn.close()

                if existing and existing["source"] in ("wazuh", "both"):
                    if existing["ip"] != ip:
                        conn = get_db()
                        conn.execute(
                            "UPDATE devices SET ip=?, last_seen=?, status='online' WHERE mac=?",
                            (ip, now_tz().strftime("%Y-%m-%d %H:%M:%S"), mac)
                        )
                        conn.commit()
                        conn.close()
                        log(f"    [~] {existing['alias'] or hostname or ip}: IP actualizada {existing['ip']} → {ip}", source="nmap")
                    continue

                # Determine display name (alias > hostname > default)
                display = (
                    (existing["alias"] if existing and existing["alias"] else None) or
                    hostname or
                    f"device-{ip.replace('.', '-')}"
                )

                # Reconcile iTop
                srv_id, iface_id, is_new = mac_reconcile(
                    mac, display, ip, org_id, device_class
                )

                if is_new:
                    log(f"    [★] NUEVO equipo: {display} ({ip}, {mac}, {vendor})", source="nmap")
                    nmap_new += 1
                else:
                    nmap_upd += 1

                # Si Zentyal RADIUS conoce la MAC, asociar usuario como Responsable
                rad_owner = zen_map.get(mac)
                if rad_owner:
                    log(f"    [+] {ip} ({mac}): usuario RADIUS 802.1X asociado → {rad_owner}", source="zentyal")

                upsert_device(
                    mac               = mac,
                    ip                = ip,
                    hostname          = hostname,
                    source            = "nmap",
                    itop_ci_id        = srv_id,
                    itop_interface_id = iface_id,
                    vendor            = vendor,
                    owner             = rad_owner
                )


            # Detect offline devices in this segment prefix
            prefix = net.rsplit(".", 1)[0] + "."
            conn   = get_db()
            prev_online = conn.execute(
                "SELECT mac, ip, hostname, alias FROM devices WHERE status='online' AND ip LIKE ?",
                (prefix + "%",)
            ).fetchall()
            conn.close()

            for dev in prev_online:
                if dev["ip"] not in disc_ips:
                    conn = get_db()
                    conn.execute("UPDATE devices SET status='offline' WHERE mac=?", (dev["mac"],))
                    conn.execute(
                        "INSERT INTO device_history (mac, status, timestamp) VALUES (?, ?, ?)",
                        (dev["mac"], "offline", now_tz().strftime("%Y-%m-%d %H:%M:%S"))
                    )
                    conn.commit()
                    conn.close()
                    dname = dev["alias"] or dev["hostname"] or dev["ip"]
                    log(f"    [!] '{dname}' ({dev['ip']}) ya NO responde en la red → offline.", level="WARN", source="nmap")
                    nmap_off += 1

        log(f"\n[✓] Fase 2 completada: {nmap_new} nuevos · {nmap_upd} actualizados · {nmap_off} offline.", source="nmap")

        # ─── FINAL SUMMARY ───────────────────────────────────────────────────
        log("", source="system")
        log(f"━ Sync completado ━  Wazuh: {wazuh_count} agentes  |  Nmap: {nmap_new} nuevos, {nmap_upd} actualizados", source="system")
        set_setting("last_sync_time",   now_tz().strftime("%Y-%m-%d %H:%M:%S"))
        set_setting("last_sync_status", f"OK — {wazuh_count} Wazuh · {nmap_new} nuevos Nmap")

        # Clean up history entries older than 30 days
        conn = get_db()
        thirty_days_ago = (now_tz() - timedelta(days=90)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("DELETE FROM device_history WHERE timestamp < ?", (thirty_days_ago,))
        conn.commit()
        conn.close()

    except Exception as e:
        log(f"[-] Error crítico en sincronización: {e}", level="ERROR", source="system")
        import traceback
        log(traceback.format_exc(), level="ERROR", source="system")
        set_setting("last_sync_status", f"ERROR: {e}")
    finally:
        _sync_running = False
        set_setting("sync_in_progress", "0")
        _update_next_sync()

# ─────────────────────────────────────────────────────────────────────────────
# SCHEDULER
# ─────────────────────────────────────────────────────────────────────────────

def _update_next_sync():
    stype = get_setting("schedule_type", "daily")
    if stype == "interval":
        mins = int(get_setting("schedule_interval", "60"))
        nxt  = now_tz() + timedelta(minutes=mins)
    else:
        t    = get_setting("schedule_time", "02:00")
        h, m = map(int, t.split(":"))
        nxt  = now_tz().replace(hour=h, minute=m, second=0, microsecond=0)
        if nxt <= now_tz():
            nxt += timedelta(days=1)
    set_setting("next_sync_time", nxt.strftime("%Y-%m-%d %H:%M:%S"))

def scheduler_loop():
    _update_next_sync()
    log("[+] Scheduler iniciado.", source="system")
    while True:
        try:
            nxt_str = get_setting("next_sync_time", "")
            if nxt_str:
                nxt = datetime.strptime(nxt_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=get_app_timezone())
                if now_tz() >= nxt:
                    log("[*] Scheduler: iniciando sync programado...", source="system")
                    threading.Thread(target=run_sync, daemon=True).start()
                    _update_next_sync()
        except Exception as e:
            log(f"[-] Scheduler error: {e}", level="ERROR")
        time.sleep(30)

# ─────────────────────────────────────────────────────────────────────────────
# HTTP SERVER
# ─────────────────────────────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        msg = fmt % args
        # Evitar registrar las peticiones repetitivas de actualización (polling) de la interfaz web
        if any(x in msg for x in ("GET /api/stats", "GET /api/logs", "GET /api/devices")):
            return
        log(f"HTTP: {msg}", source="system")

    def _json(self, data, code=200):
        body = json.dumps(data, ensure_ascii=False, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type",   "application/json; charset=utf-8")
        self.send_header("Content-Length", len(body))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()

    def _is_authenticated(self):
        cookie_header = self.headers.get("Cookie", "")
        import http.cookies
        cookies = http.cookies.SimpleCookie(cookie_header)
        token = cookies.get("session_token")
        if token and token.value in ACTIVE_SESSIONS:
            return ACTIVE_SESSIONS[token.value]
        return None

    def _html(self, tmpl="index.html"):
        try:
            path = os.path.join(BASE_DIR, "templates", tmpl)
            with open(path, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type",   "text/html; charset=utf-8")
            self.send_header("Content-Length", len(body))
            self.end_headers()
            self.wfile.write(body)
        except FileNotFoundError:
            self._json({"error": f"{tmpl} not found"}, 404)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n).decode("utf-8") if n else "{}"
        try:
            return json.loads(raw)
        except Exception:
            return {}

    def do_GET(self):
        p = self.path.split("?")[0]
        u = self._is_authenticated()

        if not u:
            if p in ("/", "/index.html", "/login.html"):
                self._html("login.html"); return
            else:
                self._json({"error": "unauthorized"}, 401); return

        if p in ("/", "/index.html"):
            self._html("index.html"); return
        if p == "/login.html":
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers(); return

        if p == "/api/me":
            self._json({"username": u["username"], "role": u["role"]}); return

        if p == "/api/users":
            if u["role"] != "admin":
                self._json({"error": "forbidden"}, 403); return
            conn = get_db()
            rows = conn.execute("SELECT username, role FROM users ORDER BY username").fetchall()
            conn.close()
            self._json([dict(r) for r in rows]); return

        if p == "/api/stats":
            conn = get_db()
            r_tot = conn.execute("SELECT COUNT(*) AS c FROM devices").fetchone()
            r_waz = conn.execute("SELECT COUNT(*) AS c FROM devices WHERE source IN ('wazuh','both')").fetchone()
            r_nmp = conn.execute("SELECT COUNT(*) AS c FROM devices WHERE source='nmap'").fetchone()
            r_onl = conn.execute("SELECT COUNT(*) AS c FROM devices WHERE status='online'").fetchone()
            total   = r_tot['c'] if r_tot else 0
            w_count = r_waz['c'] if r_waz else 0
            n_only  = r_nmp['c'] if r_nmp else 0
            online  = r_onl['c'] if r_onl else 0
            conn.close()
            self._json({
                "total":            total,
                "wazuh":            w_count,
                "nmap_only":        n_only,
                "online":           online,
                "sync_in_progress": get_setting("sync_in_progress") == "1",
                "last_sync_time":   get_setting("last_sync_time"),
                "last_sync_status": get_setting("last_sync_status"),
                "next_sync_time":   get_setting("next_sync_time"),
                "server_time":      now_tz().strftime("%Y-%m-%d %H:%M:%S")
            }); return

        if p == "/api/devices":
            conn  = get_db()
            rows  = conn.execute("""
                SELECT * FROM devices
                ORDER BY
                    CASE source WHEN 'both' THEN 0 WHEN 'wazuh' THEN 1 ELSE 2 END,
                    CASE status WHEN 'online' THEN 0 ELSE 1 END,
                    ip
            """).fetchall()
            conn.close()
            self._json([dict(r) for r in rows]); return

        if p == "/api/device":
            import urllib.parse as up
            qs  = up.parse_qs(self.path.split("?")[1] if "?" in self.path else "")
            mac = qs.get("mac", [""])[0]
            if not mac:
                self._json({"error": "mac required"}, 400); return
            conn = get_db()
            dev = conn.execute("SELECT * FROM devices WHERE mac=?", (mac,)).fetchone()
            if not dev:
                conn.close()
                self._json({"error": "not found"}, 404); return
            # History (last 30 events)
            hist = conn.execute(
                "SELECT status, timestamp FROM device_history WHERE mac=? ORDER BY id DESC LIMIT 30",
                (mac,)
            ).fetchall()
            # Uptime stats (last 90 days)
            r_on  = conn.execute("SELECT COUNT(*) AS c FROM device_history WHERE mac=? AND status='online'",  (mac,)).fetchone()
            r_off = conn.execute("SELECT COUNT(*) AS c FROM device_history WHERE mac=? AND status='offline'", (mac,)).fetchone()
            # Software packages
            pkgs = conn.execute("SELECT name, version, vendor, arch FROM device_software WHERE mac=? ORDER BY name", (mac,)).fetchall()
            conn.close()
            d = dict(dev)
            d["history"]          = [{"status": h["status"], "timestamp": h["timestamp"]} for h in reversed(hist)]
            d["history_online"]   = r_on["c"]  if r_on  else 0
            d["history_offline"]  = r_off["c"] if r_off else 0
            d["software"]         = [dict(p) for p in pkgs]
            self._json(d); return


        if p == "/api/devices/history":
            import urllib.parse as up
            qs  = up.parse_qs(self.path.split("?")[1] if "?" in self.path else "")
            mac = qs.get("mac", [""])[0]
            conn = get_db()
            rows = conn.execute("SELECT status, timestamp FROM device_history WHERE mac=? ORDER BY id DESC LIMIT 500", (mac,)).fetchall()
            conn.close()
            self._json([{"status": r["status"], "timestamp": r["timestamp"]} for r in reversed(rows)]); return

        if p == "/api/fortigate/dhcp-sync":
            ok, msg = sync_dhcp_history()
            self._json({"success": ok, "message": msg}); return

        if p == "/api/fortigate/dhcp-history":
            import urllib.parse as up
            qs      = up.parse_qs(self.path.split("?")[1] if "?" in self.path else "")
            search  = qs.get("q", [""])[0].strip().lower()
            status  = qs.get("status", ["ALL"])[0]  # ALL | active | expired
            conn    = get_db()
            base_q  = "SELECT * FROM fortigate_dhcp_history"
            clauses = []
            params  = []
            if status != "ALL":
                clauses.append("status=?")
                params.append(status)
            if search:
                clauses.append("(LOWER(ip) LIKE ? OR LOWER(mac) LIKE ? OR LOWER(hostname) LIKE ? OR LOWER(owner) LIKE ? OR LOWER(interface) LIKE ?)")
                s = f"%{search}%"
                params += [s, s, s, s, s]
            if clauses:
                base_q += " WHERE " + " AND ".join(clauses)
            base_q += " ORDER BY last_seen DESC"
            rows = conn.execute(base_q, params).fetchall()
            conn.close()
            self._json([dict(r) for r in rows]); return

        if p == "/api/fortigate/dhcp-history/export":
            import csv, io, urllib.parse as up
            conn  = get_db()
            rows  = conn.execute("SELECT ip, mac, hostname, owner, interface, vci, reserved, expire_time, status, first_seen, last_seen FROM fortigate_dhcp_history ORDER BY last_seen DESC").fetchall()
            conn.close()
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["IP", "MAC", "Hostname", "Responsable", "Interfaz", "VCI / Tipo", "Tipo Lease", "Vencimiento Lease", "Estado", "Primera Vez", "Último Visto"])
            for r in rows:
                tipo_lease = "Reserva Estática" if r["reserved"] else "Dinámica"
                writer.writerow([r["ip"], r["mac"], r["hostname"] or "", r["owner"] or "", r["interface"] or "", r["vci"] or "", tipo_lease, r["expire_time"] or "", r["status"], r["first_seen"] or "", r["last_seen"] or ""])
            csv_bytes = buf.getvalue().encode("utf-8-sig")  # BOM para Excel en español
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", "attachment; filename=\"dhcp_fortigate_historico.csv\"")
            self.send_header("Content-Length", str(len(csv_bytes)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(csv_bytes); return

        if p == "/api/segments":
            conn = get_db()
            rows = conn.execute("SELECT * FROM segments ORDER BY id").fetchall()
            conn.close()
            self._json([dict(r) for r in rows]); return

        if p == "/api/settings":
            conn = get_db()
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            conn.close()
            self._json({r["key"]: r["value"] for r in rows}); return

        if p == "/api/logs":
            import urllib.parse as up
            qs    = up.parse_qs(self.path.split("?")[1] if "?" in self.path else "")
            limit = int(qs.get("limit", ["200"])[0])
            level = qs.get("level", ["ALL"])[0]
            conn  = get_db()
            if level == "ALL":
                rows = conn.execute(
                    "SELECT * FROM logs ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM logs WHERE level=? ORDER BY id DESC LIMIT ?",
                    (level, limit)
                ).fetchall()
            conn.close()
            self._json([dict(r) for r in rows]); return


        if p == "/api/segments/scan-results":
            conn = get_db()
            segs = conn.execute("SELECT * FROM segments ORDER BY id").fetchall()
            results = []
            for s in segs:
                scans = conn.execute(
                    "SELECT * FROM segment_scans WHERE segment_id=? ORDER BY id DESC LIMIT 30",
                    (s["id"],)
                ).fetchall()
                results.append({
                    "id":      s["id"],
                    "name":    s["name"],
                    "network": s["network"],
                    "enabled": s["enabled"],
                    "scans":   [dict(r) for r in scans]
                })
            conn.close()
            self._json(results); return

        self._json({"error": "not found"}, 404)


    # ── POST ─────────────────────────────────────────────────────────────────
    def do_POST(self):
        p    = self.path.split("?")[0]
        data = self._body()

        # Rutas públicas (no requieren autenticación)
        if p == "/api/login":
            user = data.get("username")
            pwd  = data.get("password")
            conn = get_db()
            row  = conn.execute("SELECT * FROM users WHERE username=?", (user,)).fetchone()
            conn.close()
            if row and row["password"] == pwd:
                token = secrets.token_hex(32)
                ACTIVE_SESSIONS[token] = {"username": row["username"], "role": row["role"]}
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Set-Cookie", f"session_token={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(json.dumps({"success": True}).encode())
                return
            else:
                self._json({"success": False, "message": "Usuario o contraseña incorrectos."}, 200)
                return

        if p == "/api/logout":
            cookie_header = self.headers.get("Cookie", "")
            import http.cookies
            cookies = http.cookies.SimpleCookie(cookie_header)
            token = cookies.get("session_token")
            if token and token.value in ACTIVE_SESSIONS:
                del ACTIVE_SESSIONS[token.value]
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Set-Cookie", "session_token=; Path=/; Max-Age=0")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(json.dumps({"success": True}).encode())
            return

        # Rutas protegidas (requieren autenticación)
        u = self._is_authenticated()
        if not u:
            self._json({"error": "unauthorized"}, 401); return

        # Si el usuario es de solo lectura, bloquear endpoints de modificación
        if u["role"] != "admin":
            if p not in ("/api/logout",):
                self._json({"success": False, "message": "Permiso denegado. Se requieren privilegios de administrador."}, 403); return

        # Rutas de administración de usuarios (solo admin)
        if p == "/api/users/add":
            new_user = (data.get("username") or "").strip()
            new_pwd  = data.get("password")
            new_role = data.get("role")
            if not new_user or not new_pwd or new_role not in ("admin", "read-only"):
                self._json({"success": False, "message": "Datos de usuario inválidos."}, 200); return
            conn = get_db()
            conn.execute("INSERT OR REPLACE INTO users (username, password, role) VALUES (?, ?, ?)", (new_user, new_pwd, new_role))
            conn.commit()
            conn.close()
            log(f"[+] Usuario '{new_user}' ({new_role}) creado/actualizado.", source="system")
            self._json({"success": True}); return

        if p.startswith("/api/users/delete/"):
            del_user = urllib.parse.unquote(p.split("/api/users/delete/")[1]).strip()
            if del_user == u["username"]:
                self._json({"success": False, "message": "No puedes eliminar tu propia cuenta de usuario."}, 200); return
            conn = get_db()
            admin_count = conn.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]
            del_user_role = conn.execute("SELECT role FROM users WHERE username=?", (del_user,)).fetchone()
            if del_user_role and del_user_role["role"] == "admin" and admin_count <= 1:
                conn.close()
                self._json({"success": False, "message": "Debe haber al menos un usuario administrador en el sistema."}, 200); return
            conn.execute("DELETE FROM users WHERE username=?", (del_user,))
            conn.commit()
            conn.close()
            log(f"[-] Usuario '{del_user}' eliminado.", source="system")
            self._json({"success": True}); return

        if p == "/api/sync/stop":
            global _sync_cancel_requested, _sync_running
            if get_setting("sync_in_progress") == "1":
                _sync_cancel_requested = True
                log("[*] Cancelación de sincronización solicitada por el usuario.", source="system")
                if not _sync_running:
                    # Si el estado quedó atascado por un reinicio abrupto, limpiarlo
                    set_setting("sync_in_progress", "0")
                    log("[!] Sincronización no estaba activa en el servidor. Estado restablecido a inactivo.", level="WARN", source="system")
                self._json({"success": True, "message": "Cancelación solicitada."}); return
            else:
                self._json({"success": False, "message": "No hay ninguna sincronización activa para detener."}); return

        if p == "/api/logs/clear":
            conn = get_db()
            conn.execute("DELETE FROM logs")
            conn.commit()
            conn.close()
            log("[*] Historial de logs vaciado por el usuario.", source="system")
            self._json({"success": True}); return

        if p == "/api/sync/now":
            if get_setting("sync_in_progress") == "1":
                self._json({"success": False, "message": "Sincronización ya en curso."}); return
            log("[*] Sync manual iniciado desde la interfaz web.", source="system")
            threading.Thread(target=run_sync, daemon=True).start()
            self._json({"success": True}); return

        if p == "/api/settings":
            if "admin_password" in data:
                conn = get_db()
                conn.execute("UPDATE users SET password=? WHERE username=?", (data["admin_password"], u["username"]))
                conn.commit()
                conn.close()
                log(f"[+] Contraseña de usuario '{u['username']}' actualizada.", source="system")
                self._json({"success": True}); return
            for k, v in data.items():
                set_setting(k, str(v))
            _update_next_sync()
            log("[+] Configuración guardada.", source="system")
            self._json({"success": True}); return

        if p == "/api/fortigate/dhcp-sync":
            ok, msg = sync_dhcp_history()
            self._json({"success": ok, "message": msg}); return

        if p == "/api/segments/edit":
            sid  = data.get("id")
            name = (data.get("name") or "").strip()
            net  = (data.get("network") or "").strip()
            if sid and name and net:
                conn = get_db()
                conn.execute("UPDATE segments SET name=?, network=? WHERE id=?", (name, net, sid))
                conn.commit()
                conn.close()
                log(f"[+] Segmento actualizado ID {sid}: {name} ({net})", source="system")
                self._json({"success": True}); return
            else:
                self._json({"success": False, "message": "ID, nombre y red requeridos"}); return

        if p.startswith("/api/segments/scan/"):
            sid = p.split("/api/segments/scan/")[1]
            conn = get_db()
            seg_row = conn.execute("SELECT * FROM segments WHERE id=?", (sid,)).fetchone()
            conn.close()
            if not seg_row:
                self._json({"success": False, "message": "Segmento no encontrado"}); return
            def _run_segment_scan(seg):
                seg_id   = seg["id"]
                sname    = seg["name"]
                net      = seg["network"]
                log(f"[→] Escaneo manual: segmento '{sname}' ({net})...", source="nmap")
                t_start  = now_tz()
                hosts    = nmap_scan(net)
                duration = (now_tz() - t_start).total_seconds()
                log(f"    [+] {len(hosts)} hosts activos encontrados en '{sname}'.", source="nmap")
                conn2 = get_db()
                conn2.execute(
                    "INSERT INTO segment_scans (segment_id, segment_name, network, timestamp, hosts_up, duration_s) VALUES (?,?,?,?,?,?)",
                    (seg_id, sname, net, t_start.strftime("%Y-%m-%d %H:%M:%S"), len(hosts), round(duration, 1))
                )
                conn2.execute(
                    "DELETE FROM segment_scans WHERE segment_id=? AND id NOT IN (SELECT id FROM segment_scans WHERE segment_id=? ORDER BY id DESC LIMIT 30)",
                    (seg_id, seg_id)
                )
                conn2.commit()
                conn2.close()
            threading.Thread(target=_run_segment_scan, args=(dict(seg_row),), daemon=True).start()
            self._json({"success": True, "message": f"Escaneo de '{seg_row['name']}' iniciado."}); return

        if p == "/api/segments/add":
            name = (data.get("name") or "").strip()
            net  = (data.get("network") or "").strip()
            if name and net:
                conn = get_db()
                conn.execute("INSERT INTO segments (name, network, enabled) VALUES (?,?,1)", (name, net))
                conn.commit()
                conn.close()
                log(f"[+] Segmento añadido: {name} ({net})", source="system")
                self._json({"success": True})
            else:
                self._json({"success": False, "message": "Nombre y red requeridos"}); return

        elif p.startswith("/api/segments/toggle/"):
            sid = p.split("/")[-1]
            conn = get_db()
            conn.execute("UPDATE segments SET enabled = CASE WHEN enabled=1 THEN 0 ELSE 1 END WHERE id=?", (sid,))
            conn.commit()
            conn.close()
            self._json({"success": True}); return

        elif p.startswith("/api/segments/delete/"):
            sid = p.split("/")[-1]
            conn = get_db()
            conn.execute("DELETE FROM segments WHERE id=?", (sid,))
            conn.commit()
            conn.close()
            self._json({"success": True}); return

        elif p.startswith("/api/devices/edit/"):
            mac = urllib.parse.unquote(p.split("/api/devices/edit/")[1])
            conn = get_db()
            conn.execute(
                "UPDATE devices SET alias=?, owner=?, group_name=?, notes=? WHERE mac=?",
                (data.get("alias"), data.get("owner"),
                 data.get("group_name"), data.get("notes"), mac)
            )
            conn.commit()
            conn.close()
            log(f"[+] Dispositivo {mac} editado manualmente.", source="system")
            self._json({"success": True}); return

        elif p == "/api/test/wazuh":
            url  = data.get("wazuh_url",      get_setting("wazuh_url"))
            user = data.get("wazuh_user",     get_setting("wazuh_user"))
            pwd  = data.get("wazuh_password", get_setting("wazuh_password"))
            w    = WazuhClient(url, user, pwd)
            ok   = w.authenticate()
            self._json({"success": ok}); return

        elif p == "/api/test/itop":
            url  = data.get("itop_url",      get_setting("itop_url"))
            user = data.get("itop_user",     get_setting("itop_user"))
            pwd  = data.get("itop_password", get_setting("itop_password"))
            # Temporarily override settings
            orig = (get_setting("itop_url"), get_setting("itop_user"), get_setting("itop_password"))
            set_setting("itop_url",      url)
            set_setting("itop_user",     user)
            set_setting("itop_password", pwd)
            res  = call_itop("core/get", "Organization", key_query="SELECT Organization")
            set_setting("itop_url",      orig[0])
            set_setting("itop_user",     orig[1])
            set_setting("itop_password", orig[2])
            self._json({"success": res is not None}); return

        elif p == "/api/test/fortigate":
            url   = data.get("fortigate_url",   get_setting("fortigate_url"))
            token = data.get("fortigate_token", get_setting("fortigate_token"))
            vdom  = data.get("fortigate_vdom",  get_setting("fortigate_vdom", "root"))
            cli = FortiGateClient(url, token, vdom)
            ok, msg = cli.validate_connection()
            self._json({"success": ok, "message": msg}); return

        else:
            self._json({"error": "not found"}, 404)


    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin",  "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

# ─────────────────────────────────────────────────────────────────────────────
# ENTRYPOINT & HTTPS SERVER (DUAL PROTOCOL: HTTP REDIRECT + HTTPS)
# ─────────────────────────────────────────────────────────────────────────────

PORT = 5004
CERT_FILE = os.path.join(BASE_DIR, "cert.pem")
KEY_FILE  = os.path.join(BASE_DIR, "key.pem")

def ensure_ssl_certs():
    """Generates self-signed SSL certificates with Subject Alternative Names (SAN) if they don't exist."""
    if not (os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE)):
        try:
            log("[*] Generando certificado SSL autofirmado (HTTPS + SAN)...", source="system")
            san_ext = "subjectAltName=IP:192.168.2.126,IP:192.168.1.156,IP:127.0.0.1,DNS:localhost,DNS:sync-inventario"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", KEY_FILE,
                "-out", CERT_FILE,
                "-days", "3650",
                "-nodes",
                "-subj", "/CN=192.168.2.126/O=Netsync",
                "-addext", san_ext
            ], check=True, capture_output=True)
            log(f"[+] Certificados SSL listos ({CERT_FILE}, {KEY_FILE}).", source="system")
        except Exception as e:
            log(f"[-] Error al generar certificados SSL: {e}", level="ERROR", source="system")

class DualProtocolServer(ThreadingHTTPServer):
    """
    ThreadingHTTPServer that seamlessly handles both HTTPS and plain HTTP on the same port.
    If a client connects with plain HTTP (e.g. http://192.168.2.126:5004/), it sends a 302 redirect
    to https://192.168.2.126:5004/.
    """
    def __init__(self, server_address, RequestHandlerClass, ssl_context=None):
        super().__init__(server_address, RequestHandlerClass)
        self.ssl_context = ssl_context

    def get_request(self):
        while True:
            sock, client_address = self.socket.accept()
            if not self.ssl_context:
                return sock, client_address
            try:
                sock.settimeout(3.0)
                peek = sock.recv(6, socket.MSG_PEEK)
                if not peek:
                    sock.close()
                    continue
                if peek[0] == 0x16:  # TLS Handshake ClientHello
                    ssock = self.ssl_context.wrap_socket(sock, server_side=True)
                    ssock.settimeout(None)
                    return ssock, client_address
                else:  # Plain HTTP -> Redirect to HTTPS
                    data = sock.recv(2048).decode("latin1", errors="ignore")
                    host = f"192.168.2.126:{self.server_port}"
                    path = "/"
                    lines = data.split("\r\n")
                    if lines and len(lines[0].split()) >= 2:
                        path = lines[0].split()[1]
                    for line in lines:
                        if line.lower().startswith("host:"):
                            host = line.split(":", 1)[1].strip()
                    if ":" not in host and self.server_port not in (80, 443):
                        host = f"{host}:{self.server_port}"
                    redirect_url = f"https://{host}{path}"
                    body = (
                        f"<!DOCTYPE html><html><head><meta http-equiv=\"refresh\" content=\"0;url={redirect_url}\">"
                        f"<title>Redirecting</title></head><body>Redirecting to <a href=\"{redirect_url}\">{redirect_url}</a></body></html>"
                    ).encode("utf-8")
                    resp = (
                        f"HTTP/1.1 302 Found\r\n"
                        f"Location: {redirect_url}\r\n"
                        f"Content-Type: text/html; charset=utf-8\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("utf-8") + body
                    try:
                        sock.sendall(resp)
                    except Exception:
                        pass
                    try:
                        sock.close()
                    except Exception:
                        pass
                    continue
            except Exception:
                try:
                    sock.close()
                except Exception:
                    pass
                continue

    def handle_error(self, request, client_address):
        exc_type, exc_val, _ = sys.exc_info()
        if exc_type and issubclass(exc_type, (ssl.SSLError, ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)

def main():
    init_db()
    set_setting("sync_in_progress", "0")
    ensure_ssl_certs()
    
    threading.Thread(target=scheduler_loop, daemon=True).start()

    ssl_ctx = None
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        try:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
        except Exception as e:
            log(f"[-] Error cargando certificados SSL: {e}", level="WARN", source="system")

    server = DualProtocolServer(("0.0.0.0", PORT), Handler, ssl_context=ssl_ctx)
    log(f"{'━'*60}", source="system")
    if ssl_ctx:
        log(f"  Netsync (HTTPS)         →  https://192.168.2.126:{PORT}", source="system")
        log(f"  Redirección HTTP activa →  http://192.168.2.126:{PORT} ➔ HTTPS", source="system")
        log(f"  Certificado SSL         →  {CERT_FILE}", source="system")
    else:
        log(f"  Netsync (HTTP)          →  http://0.0.0.0:{PORT}", source="system")
    log(f"{'━'*60}", source="system")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("[*] Servidor detenido.", source="system")

if __name__ == "__main__":
    main()