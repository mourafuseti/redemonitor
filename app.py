import csv
from concurrent.futures import ThreadPoolExecutor
import functools
import asyncio
import base64
import hashlib
import hmac
import io
import ipaddress
import json
import math
import os
import re
import secrets
import smtplib
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import shlex
import uuid
import urllib.error
import urllib.parse
import urllib.request
import requests
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable, TypeVar

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    Response,
    session,
    url_for,
)
from redis import Redis
from redis.exceptions import RedisError
from rq import Queue, Retry
import paramiko
import routeros_api
from pysnmp.hlapi.v3arch import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    get_cmd,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


MONITORED_PORTS = {
    22: "SSH",
    53: "DNS TCP",
    80: "HTTP",
    443: "HTTPS",
    3389: "RDP",
    135: "MSRPC",
    139: "NetBIOS-SSN",
    445: "Microsoft-DS",
    2179: "VMRDP",
    1900: "UPNP",
    21: "FTP",
    23: "Telnet",
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
    389: "LDAP",
    465: "SMTPS",
    587: "SMTP Submission",
    636: "LDAPS",
    8080: "HTTP Alternativo",
    8443: "HTTPS Alternativo",
    9100: "Impressora",
    3306: "MySQL",
    1433: "MSSQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
}

PUBLIC_INTERNET_TARGETS = {
    "8.8.8.8": "Google Public DNS",
    "1.1.1.1": "Cloudflare DNS",
}

DEVICE_TYPES = {
    "router": {
        "label": "Roteador",
        "icon": "📡",
        "image": "images/router.svg",
    },
    "switch": {"label": "Switch", "icon": "🔀"},
    "mikrotik": {"label": "MikroTik", "icon": "🛜"},
    "server": {"label": "Servidor", "icon": "🗄️"},
    "computer": {"label": "Computador", "icon": "🖥️"},
    "printer": {"label": "Impressora", "icon": "🖨️"},
    "camera": {"label": "Câmera", "icon": "📷"},
    "internet": {"label": "Internet", "icon": "🌐"},
}

F = TypeVar("F", bound=Callable[..., Any])
STATIC_FOLDER = Path(__file__).parent / "static"
NOC_FOLDER = STATIC_FOLDER / "noc"
BRANDING_FOLDER = STATIC_FOLDER / "branding"

MIKROTIK_SNMP_PRESETS = {
    "uptime": {"label": "Uptime", "oid": "1.3.6.1.2.1.1.3.0"},
    "cpu_load": {"label": "CPU load", "oid": "1.3.6.1.4.1.14988.1.1.3.11.0"},
    "free_memory": {"label": "Memória livre", "oid": "1.3.6.1.4.1.14988.1.1.3.10.0"},
    "total_memory": {"label": "Memória total", "oid": "1.3.6.1.4.1.14988.1.1.3.7.0"},
    "core_voltage": {"label": "Tensão core", "oid": "1.3.6.1.4.1.14988.1.1.3.1.0"},
    "current": {"label": "Corrente", "oid": "1.3.6.1.4.1.14988.1.1.3.3.0"},
    "if_in_octets": {"label": "Entrada interface", "oid": "1.3.6.1.2.1.31.1.1.1.6.{index}"},
    "if_out_octets": {"label": "Saída interface", "oid": "1.3.6.1.2.1.31.1.1.1.10.{index}"},
    "if_oper_status": {"label": "Estado interface", "oid": "1.3.6.1.2.1.2.2.1.8.{index}"},
}

ROUTEROS_COMMAND_PRESETS = {
    "routeros_api_cpu": {"label": "CPU API", "command": "/system/resource/print"},
    "routeros_api_ram": {"label": "RAM API", "command": "/system/resource/print"},
    "routeros_api_interface_traffic": {"label": "Tráfego interface API", "command": "/interface/monitor-traffic interface={interface} once"},
    "routeros_ssh_cpu": {"label": "CPU SSH", "command": "/system resource print"},
    "routeros_ssh_ram": {"label": "RAM SSH", "command": "/system resource print"},
    "routeros_ssh_interface_traffic": {"label": "Tráfego interface SSH", "command": "/interface monitor-traffic {interface} once"},
}


def valid_private_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return (
        address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_unspecified
        and not address.is_reserved
    )


def valid_hex_color(value: str) -> bool:
    return re.fullmatch(r"#[0-9a-fA-F]{6}", value) is not None


def ping_host(address: str) -> tuple[bool, str | None, str | None]:
    if os.name == "nt":
        command = ["ping", "-n", "1", "-w", "1000", address]
    else:
        command = ["ping", "-c", "1", "-W", "1", address]
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
            timeout=1.5,
            text=True,
            errors="replace",
        )
    except FileNotFoundError:
        return False, None, "comando ping não encontrado no servidor"
    except subprocess.TimeoutExpired:
        return False, None, None

    online = result.returncode == 0
    match = re.search(
        r"(?:time|tempo)\s*([=<])\s*([\d.,]+)\s*ms",
        result.stdout or "",
        re.IGNORECASE,
    )
    if not online or match is None:
        return online, None, None

    latency = f"{float(match.group(2).replace(',', '.')):g} ms"
    if match.group(1) == "<":
        latency = f"< {latency}"
    return True, latency, None


def check_host(address: str) -> dict[str, Any]:
    if address in PUBLIC_INTERNET_TARGETS:
        online, ping_ms, ping_error = ping_host(address)
        return {
            "online": online,
            "ping_ms": ping_ms,
            "ping_error": ping_error,
            "ports": [],
        }
    if not valid_private_ip(address):
        return {
            "online": False,
            "ping_ms": None,
            "ping_error": "Destino fora da lista autorizada.",
            "ports": [],
        }

    online, ping_ms, ping_error = ping_host(address)
    def check_port(item: tuple[int, str]) -> dict[str, Any]:
        port, service = item
        try:
            with socket.create_connection((address, port), timeout=0.4):
                is_open = True
        except OSError:
            is_open = False
        return {"number": port, "service": service, "is_open": is_open}

    with ThreadPoolExecutor(max_workers=16) as executor:
        ports = list(executor.map(check_port, MONITORED_PORTS.items()))
    return {
        "online": online,
        "ping_ms": ping_ms,
        "ping_error": ping_error,
        "ports": ports,
    }


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    @app.get("/static/<path:filename>", endpoint="static")
    def static_file(filename: str) -> Any:
        return send_from_directory(STATIC_FOLDER, filename)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("NETMON_SECRET_KEY"),
        DATABASE=os.environ.get(
            "NETMON_DATABASE", str(Path(app.instance_path) / "netmon.sqlite")
        ),
        BOOTSTRAP_ADMIN_USERNAME=os.environ.get("NETMON_ADMIN_USER"),
        BOOTSTRAP_ADMIN_PASSWORD=os.environ.get("NETMON_ADMIN_PASSWORD"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("NETMON_COOKIE_SECURE") == "1",
        MAX_CONTENT_LENGTH=5_000_000,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("Defina NETMON_SECRET_KEY antes de iniciar o sistema.")

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    def get_db() -> sqlite3.Connection:
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db

    @app.teardown_appcontext
    def close_db(_error: BaseException | None = None) -> None:
        database = g.pop("db", None)
        if database is not None:
            database.close()

    def initialize_database() -> None:
        database_path = Path(app.config["DATABASE"])
        database_path.parent.mkdir(parents=True, exist_ok=True)
        database = get_db()
        database.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'client'))
            );
            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                address TEXT NOT NULL,
                device_type TEXT NOT NULL DEFAULT 'router',
                color TEXT NOT NULL DEFAULT '#6ee7b7',
                map_x REAL,
                map_y REAL,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS hosts_user_id_idx ON hosts(user_id);
            CREATE TABLE IF NOT EXISTS measurements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                online INTEGER NOT NULL CHECK (online IN (0, 1)),
                ping_ms REAL,
                open_ports INTEGER
            );
            CREATE INDEX IF NOT EXISTS measurements_host_checked_idx
                ON measurements(host_id, checked_at DESC);
            CREATE TABLE IF NOT EXISTS port_measurements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                port INTEGER NOT NULL,
                is_open INTEGER NOT NULL CHECK (is_open IN (0, 1))
            );
            CREATE INDEX IF NOT EXISTS port_measurements_host_port_idx
                ON port_measurements(host_id, port, checked_at DESC);
            CREATE TABLE IF NOT EXISTS host_alert_states (
                host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
                last_online INTEGER NOT NULL CHECK (last_online IN (0, 1)),
                last_open_ports TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL,
                used_at TEXT
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS audit_logs_created_idx
                ON audit_logs(created_at DESC);
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS sensors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                protocol TEXT NOT NULL CHECK (protocol IN ('snmp_v2c', 'routeros_api', 'routeros_ssh')),
                metric TEXT NOT NULL,
                oid_or_command TEXT NOT NULL,
                warning_value REAL,
                critical_value REAL,
                status TEXT NOT NULL DEFAULT 'unknown',
                value REAL,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS sensor_measurements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sensor_id INTEGER NOT NULL REFERENCES sensors(id) ON DELETE CASCADE,
                checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                value REAL,
                status TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sensor_measurements_sensor_checked_idx
                ON sensor_measurements(sensor_id, checked_at DESC);
            CREATE INDEX IF NOT EXISTS sensors_host_idx ON sensors(host_id);
            CREATE TABLE IF NOT EXISTS host_dependencies (
                parent_host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                child_host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                PRIMARY KEY (parent_host_id, child_host_id)
            );
            CREATE TABLE IF NOT EXISTS noc_floorplans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                uploaded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS noc_positions (
                host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
                x REAL NOT NULL,
                y REAL NOT NULL,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS host_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                target_host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                CHECK (source_host_id < target_host_id),
                UNIQUE (source_host_id, target_host_id)
            );
            """
        )
        users_sql = database.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='users'"
        ).fetchone()
        if users_sql and "CHECK (role IN ('admin', 'client'))" in users_sql["sql"]:
            database.execute("PRAGMA foreign_keys = OFF")
            database.executescript(
                """
                CREATE TABLE users_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (
                        role IN ('admin', 'operator', 'viewer', 'client')
                    ),
                    totp_secret TEXT,
                    totp_enabled INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO users_new (id, username, password_hash, role)
                SELECT id, username, password_hash, role FROM users;
                DROP TABLE users;
                ALTER TABLE users_new RENAME TO users;
                """
            )
            database.execute("PRAGMA foreign_keys = ON")
        host_columns = {
            row["name"] for row in database.execute("PRAGMA table_info(hosts)")
        }
        if "device_type" not in host_columns:
            database.execute(
                "ALTER TABLE hosts ADD COLUMN device_type "
                "TEXT NOT NULL DEFAULT 'router'"
            )
        if "map_x" not in host_columns:
            database.execute("ALTER TABLE hosts ADD COLUMN map_x REAL")
        if "map_y" not in host_columns:
            database.execute("ALTER TABLE hosts ADD COLUMN map_y REAL")
        if "color" not in host_columns:
            database.execute(
                "ALTER TABLE hosts ADD COLUMN color "
                "TEXT NOT NULL DEFAULT '#6ee7b7'"
            )
        admin_exists = database.execute(
            "SELECT 1 FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone()
        if not admin_exists:
            username = app.config["BOOTSTRAP_ADMIN_USERNAME"]
            password = app.config["BOOTSTRAP_ADMIN_PASSWORD"]
            if not username or not password:
                raise RuntimeError(
                    "Primeira execução: defina NETMON_ADMIN_USER e "
                    "NETMON_ADMIN_PASSWORD para criar o administrador."
                )
            if len(password) < 12:
                raise RuntimeError(
                    "NETMON_ADMIN_PASSWORD deve ter pelo menos 12 caracteres."
                )
            database.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username.strip(), generate_password_hash(password), "admin"),
            )
        database.commit()

        user_columns = {
            row["name"] for row in database.execute("PRAGMA table_info(users)")
        }
        if "totp_secret" not in user_columns:
            database.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
        if "totp_enabled" not in user_columns:
            database.execute(
                "ALTER TABLE users ADD COLUMN totp_enabled INTEGER "
                "NOT NULL DEFAULT 0"
            )
        database.commit()

    def run_monitor_cycle() -> None:
        database = get_db()
        hosts = database.execute(
            "SELECT id, address FROM hosts ORDER BY id"
        ).fetchall()
        for host in hosts:
            try:
                result = check_host(host["address"])
                open_ports = (
                    sum(port["is_open"] for port in result["ports"])
                    if result["ports"]
                    else None
                )
                record_measurement(
                    host["id"], result["online"], result["ping_ms"], open_ports
                )
                record_port_measurements(host["id"], result["ports"])
                evaluate_alert_state(
                    host["id"],
                    host["address"],
                    result["online"],
                    result["ports"],
                )
            except Exception:
                app.logger.exception(
                    "Falha ao monitorar o equipamento %s.", host["id"]
                )
        database.commit()
        run_sensor_cycle()

    def snmp_v2c_get(address: str, oid: str, community: str) -> float:
        async def query() -> tuple:
            target = await UdpTransportTarget.create(
                (address, 161),
                timeout=2,
                retries=1,
            )
            return await get_cmd(
                SnmpEngine(),
                CommunityData(community, mpModel=1),
                target,
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
            )

        error_indication, error_status, error_index, var_binds = asyncio.run(query())
        if error_indication:
            raise RuntimeError(str(error_indication))
        if error_status:
            raise RuntimeError(str(error_status.prettyPrint()))
        value = var_binds[0][1]
        return float(value)

    def routeros_api_get(address: str, command: str) -> float:
        user = config_value("routeros_user", "NETMON_ROUTEROS_USER")
        password = config_value("routeros_password", "NETMON_ROUTEROS_PASSWORD")
        connection = routeros_api.RouterOsApiPool(
            address,
            username=user,
            password=password,
            plaintext_login=True,
        )
        api = connection.get_api()
        tokens = shlex.split(command)
        first = tokens[0] if tokens else command
        path, _, action = first.rstrip("/").rpartition("/")
        resource_path = path or first
        action = action or "print"
        args = {}
        for token in tokens[1:]:
            if "=" in token:
                key, value = token.split("=", 1)
                args[key] = value
            else:
                args[token] = ""
        resource = api.get_resource(resource_path)
        result = resource.call(action, args)
        connection.disconnect()
        row = result[0] if result else {}
        return float(
            row.get("cpu-load")
            or row.get("free-memory")
            or row.get("rx-bits-per-second")
            or row.get("tx-bits-per-second")
            or 0
        )

    def routeros_ssh_get(address: str, command: str, metric: str = "") -> float:
        user = config_value("routeros_ssh_user", "NETMON_ROUTEROS_SSH_USER")
        password = config_value("routeros_ssh_password", "NETMON_ROUTEROS_SSH_PASSWORD")
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(address, username=user, password=password, timeout=5)
        _, stdout, _ = client.exec_command(command)
        output = stdout.read().decode("utf-8", "replace")
        client.close()
        metric_lower = metric.lower()
        if "cpu" in metric_lower:
            match = re.search(r"cpu-load:\s*([-+]?\d+(?:\.\d+)?)", output, re.I)
            if match:
                return float(match.group(1))
        if "ram" in metric_lower:
            match = re.search(r"free-memory:\s*([-+]?\d+(?:\.\d+)?)", output, re.I)
            if match:
                return float(match.group(1))
        numbers = re.findall(r"[-+]?\d+(?:\.\d+)?", output)
        if not numbers:
            raise RuntimeError("Comando SSH não retornou valor numérico.")
        return float(numbers[-1])

    def evaluate_threshold(value: float, warning: float | None, critical: float | None) -> str:
        if critical is not None and value >= critical:
            return "down"
        if warning is not None and value >= warning:
            return "warning"
        return "up"

    def dependency_paused(host_id: int) -> bool:
        database = get_db()
        row = database.execute(
            """
            SELECT 1 FROM host_dependencies
            JOIN host_alert_states ON host_alert_states.host_id = parent_host_id
            WHERE child_host_id = ? AND host_alert_states.last_online = 0
            LIMIT 1
            """,
            (host_id,),
        ).fetchone()
        return row is not None

    def webhook_post(payload: dict[str, Any]) -> None:
        url = config_value("webhook_url", "NETMON_WEBHOOK_URL")
        if not url:
            return
        text = (
            f"Sensor {payload.get('metric', 'unknown')}: "
            f"{payload.get('status', 'unknown')} "
            f"({payload.get('value', '—')})"
        )
        lower_url = url.lower()
        if "discord.com" in lower_url:
            body = {"content": text}
        elif "slack.com" in lower_url or "office.com" in lower_url:
            body = {"text": text}
        else:
            body = payload
        requests.post(url, json=body, timeout=8).raise_for_status()

    def run_sensor_cycle() -> None:
        database = get_db()
        sensors = database.execute(
            "SELECT id, host_id, protocol, metric, oid_or_command, "
            "warning_value, critical_value, status FROM sensors"
        ).fetchall()
        for sensor in sensors:
            try:
                if dependency_paused(sensor["host_id"]):
                    status = "paused"
                    value = None
                else:
                    community = config_value(
                        "snmp_community", "NETMON_SNMP_COMMUNITY", "public"
                    )
                    if sensor["protocol"] == "snmp_v2c":
                        value = snmp_v2c_get(
                            database.execute(
                                "SELECT address FROM hosts WHERE id = ?",
                                (sensor["host_id"],),
                            ).fetchone()["address"],
                            sensor["oid_or_command"],
                            community,
                        )
                    elif sensor["protocol"] == "routeros_api":
                        address = database.execute(
                            "SELECT address FROM hosts WHERE id = ?",
                            (sensor["host_id"],),
                        ).fetchone()["address"]
                        value = routeros_api_get(address, sensor["oid_or_command"])
                    else:
                        address = database.execute(
                            "SELECT address FROM hosts WHERE id = ?",
                            (sensor["host_id"],),
                        ).fetchone()["address"]
                        value = routeros_ssh_get(
                            address,
                            sensor["oid_or_command"],
                            sensor["metric"],
                        )
                    status = evaluate_threshold(
                        value,
                        sensor["warning_value"],
                        sensor["critical_value"],
                    )
                database.execute(
                    "UPDATE sensors SET status=?, value=?, updated_at=CURRENT_TIMESTAMP "
                    "WHERE id=?",
                    (status, value, sensor["id"]),
                )
                database.execute(
                    "INSERT INTO sensor_measurements "
                    "(sensor_id, value, status) VALUES (?, ?, ?)",
                    (sensor["id"], value, status),
                )
                database.execute(
                    """
                    DELETE FROM sensor_measurements
                    WHERE sensor_id = ?
                      AND id NOT IN (
                          SELECT id FROM sensor_measurements
                          WHERE sensor_id = ?
                          ORDER BY checked_at DESC, id DESC
                          LIMIT 500
                      )
                    """,
                    (sensor["id"], sensor["id"]),
                )
                if status != sensor["status"]:
                    webhook_post(
                        {
                            "type": "sensor_state",
                            "sensor_id": sensor["id"],
                            "metric": sensor["metric"],
                            "status": status,
                            "value": value,
                        }
                    )
            except Exception:
                app.logger.exception("Falha no sensor %s.", sensor["id"])
                database.execute(
                    "UPDATE sensors SET status='unknown', updated_at=CURRENT_TIMESTAMP "
                    "WHERE id=?",
                    (sensor["id"],),
                )
        database.commit()

    app.extensions["run_sensor_cycle"] = run_sensor_cycle

    app.extensions["monitor_run_once"] = run_monitor_cycle

    def read_setting(key: str, default: str = "") -> str:
        database = sqlite3.connect(app.config["DATABASE"])
        try:
            row = database.execute(
                "SELECT value FROM settings WHERE key = ?", (key,)
            ).fetchone()
            return row[0] if row else default
        finally:
            database.close()

    def config_value(key: str, env_name: str, default: str = "") -> str:
        stored = read_setting(key, "")
        return stored if stored else os.environ.get(env_name, default)

    def validate_redis_url(redis_url: str) -> None:
        parsed = urllib.parse.urlparse(redis_url)
        local_hosts = {"127.0.0.1", "localhost", "::1"}
        if parsed.scheme == "redis":
            if parsed.hostname not in local_hosts:
                raise RuntimeError(
                    "Redis remoto deve usar rediss:// com autenticação."
                )
        elif parsed.scheme == "rediss":
            if not parsed.password:
                raise RuntimeError(
                    "rediss:// exige senha/autenticação Redis."
                )
        else:
            raise RuntimeError(
                "NETMON_REDIS_URL deve usar redis:// local ou rediss://."
            )

    with app.app_context():
        initialize_database()

    @app.before_request
    def protect_post_requests() -> None:
        if request.method == "POST":
            submitted = request.form.get("csrf_token", "")
            expected = session.get("_csrf_token", "")
            if not expected or not secrets.compare_digest(submitted, expected):
                abort(400, description="Token de segurança inválido. Atualize a página.")

    @app.context_processor
    def provide_template_helpers() -> dict[str, Any]:
        def csrf_token() -> str:
            if "_csrf_token" not in session:
                session["_csrf_token"] = secrets.token_urlsafe(32)
            return session["_csrf_token"]

        return {
            "csrf_token": csrf_token,
            "system_name": read_setting("system_name", "Rede Monitor"),
            "system_logo": read_setting("system_logo", ""),
        }

    def login_required(view: F) -> F:
        @functools.wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if g.get("user") is None:
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped  # type: ignore[return-value]

    def record_audit(
        user_id: int | None,
        action: str,
        details: str,
    ) -> None:
        get_db().execute(
            "INSERT INTO audit_logs (user_id, action, details) VALUES (?, ?, ?)",
            (user_id, action, details),
        )
        get_db().commit()

    def parse_latency_ms(value: str | None) -> float | None:
        if value is None:
            return None
        match = re.search(r"([\d.,]+)", value)
        return float(match.group(1).replace(",", ".")) if match else None

    def record_measurement(
        host_id: int,
        online: bool,
        ping_ms: str | None,
        open_ports: int | None = None,
    ) -> None:
        get_db().execute(
            "INSERT INTO measurements (host_id, online, ping_ms, open_ports) "
            "VALUES (?, ?, ?, ?)",
            (host_id, int(online), parse_latency_ms(ping_ms), open_ports),
        )
        get_db().execute(
            """
            DELETE FROM measurements
            WHERE host_id = ?
              AND id NOT IN (
                  SELECT id FROM measurements
                  WHERE host_id = ?
                  ORDER BY checked_at DESC, id DESC
                  LIMIT 100
              )
            """,
            (host_id, host_id),
        )

    def record_port_measurements(
        host_id: int,
        ports: list[dict[str, Any]],
    ) -> None:
        get_db().executemany(
            "INSERT INTO port_measurements (host_id, port, is_open) "
            "VALUES (?, ?, ?)",
            (
                (host_id, port["number"], int(port["is_open"]))
                for port in ports
            ),
        )

    def send_telegram_alert(message: str) -> bool:
        token = config_value(
            "telegram_token", "NETMON_TELEGRAM_BOT_TOKEN"
        ).strip()
        chat_id = config_value(
            "telegram_chat_id", "NETMON_TELEGRAM_CHAT_ID"
        ).strip()
        if not token or not chat_id:
            return False
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        body = urllib.parse.urlencode(
            {"chat_id": chat_id, "text": message, "disable_web_page_preview": "1"}
        ).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=8) as response:
                payload = json.loads(response.read().decode("utf-8"))
            if not payload.get("ok"):
                app.logger.error("Telegram recusou o alerta: %s", payload)
                return False
            return True
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
            app.logger.error("Falha ao enviar alerta pelo Telegram: %s", error)
            return False

    def send_email_alert(subject: str, message: str) -> bool:
        host = config_value("smtp_host", "NETMON_SMTP_HOST").strip()
        sender = config_value("smtp_from", "NETMON_SMTP_FROM").strip()
        recipients = config_value("smtp_to", "NETMON_SMTP_TO").strip()
        if not host or not sender or not recipients:
            return False
        try:
            port = int(config_value("smtp_port", "NETMON_SMTP_PORT", "587"))
        except ValueError:
            app.logger.error("NETMON_SMTP_PORT inválido.")
            return False
        email = EmailMessage()
        email["Subject"] = subject
        email["From"] = sender
        email["To"] = recipients
        email.set_content(message)
        username = config_value("smtp_user", "NETMON_SMTP_USER").strip()
        password = config_value("smtp_password", "NETMON_SMTP_PASSWORD")
        use_ssl = config_value("smtp_ssl", "NETMON_SMTP_SSL", "0") == "1"
        use_tls = config_value("smtp_tls", "NETMON_SMTP_TLS", "1") == "1"
        try:
            tls_context = ssl.create_default_context()
            if use_ssl:
                with smtplib.SMTP_SSL(
                    host,
                    port,
                    timeout=8,
                    context=tls_context,
                ) as smtp:
                    if username:
                        smtp.login(username, password)
                    smtp.send_message(email)
            else:
                with smtplib.SMTP(host, port, timeout=8) as smtp:
                    if use_tls:
                        smtp.starttls(context=tls_context)
                    if username:
                        smtp.login(username, password)
                    smtp.send_message(email)
            return True
        except (smtplib.SMTPException, OSError, TimeoutError) as error:
            app.logger.error("Falha ao enviar alerta por e-mail: %s", error)
            return False

    def send_alerts(subject: str, message: str) -> None:
        telegram_configured = bool(
            config_value("telegram_token", "NETMON_TELEGRAM_BOT_TOKEN").strip()
            and config_value(
                "telegram_chat_id", "NETMON_TELEGRAM_CHAT_ID"
            ).strip()
        )
        email_configured = bool(
            config_value("smtp_host", "NETMON_SMTP_HOST").strip()
            and config_value("smtp_from", "NETMON_SMTP_FROM").strip()
            and config_value("smtp_to", "NETMON_SMTP_TO").strip()
        )
        if telegram_configured:
            send_telegram_alert(message)
        if email_configured:
            send_email_alert(subject, message)
        if not telegram_configured and not email_configured:
            app.logger.warning(
                "Alerta gerado, mas Telegram/e-mail não estão configurados."
            )

    app.extensions["send_email_alert"] = send_email_alert

    def totp_secret() -> str:
        return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")

    def verify_totp(secret: str, code: str, window: int = 1) -> bool:
        if not code.isdigit() or len(code) != 6:
            return False
        padding = "=" * (-len(secret) % 8)
        key = base64.b32decode(secret + padding, casefold=True)
        timestamp = int(datetime.now(timezone.utc).timestamp())
        for offset in range(-window, window + 1):
            counter = (timestamp // 30) + offset
            digest = hmac.new(
                key,
                counter.to_bytes(8, "big"),
                hashlib.sha1,
            ).digest()
            index = digest[-1] & 0x0F
            value = int.from_bytes(digest[index:index + 4], "big") & 0x7FFFFFFF
            expected = f"{value % 1_000_000:06d}"
            if secrets.compare_digest(code, expected):
                return True
        return False

    def evaluate_alert_state(
        host_id: int,
        address: str,
        online: bool,
        ports: list[dict[str, Any]],
    ) -> None:
        database = get_db()
        previous = database.execute(
            "SELECT last_online, last_open_ports FROM host_alert_states "
            "WHERE host_id = ?",
            (host_id,),
        ).fetchone()
        current_open_ports = sorted(
            port["number"] for port in ports if port["is_open"]
        )
        current_open_ports_json = json.dumps(current_open_ports)
        if previous is None:
            database.execute(
                "INSERT INTO host_alert_states "
                "(host_id, last_online, last_open_ports) VALUES (?, ?, ?)",
                (host_id, int(online), current_open_ports_json),
            )
            return
        previous_online = bool(previous["last_online"])
        previous_open_ports = set(json.loads(previous["last_open_ports"]))
        current_open_ports_set = set(current_open_ports)
        changes = []
        if previous_online and not online:
            changes.append("OFFLINE")
        elif not previous_online and online:
            changes.append("RECUPERADO")
        for port in sorted(previous_open_ports - current_open_ports_set):
            changes.append(f"porta {port} fechou")
        for port in sorted(current_open_ports_set - previous_open_ports):
            changes.append(f"porta {port} abriu")
        if changes:
            subject = f"Rede Monitor: {address}"
            message = (
                f"Equipamento {address}\n"
                f"Alterações: {', '.join(changes)}\n"
                f"Estado atual: {'online' if online else 'offline'}"
            )
            send_alerts(subject, message)
        database.execute(
            "UPDATE host_alert_states SET last_online = ?, last_open_ports = ?, "
            "updated_at = CURRENT_TIMESTAMP WHERE host_id = ?",
            (int(online), current_open_ports_json, host_id),
        )

    def build_map_view(hosts: list[sqlite3.Row]) -> tuple[
        list[dict[str, Any]],
        list[dict[str, Any]],
        int,
        int,
    ]:
        database = get_db()
        column_count = min(4, max(1, math.ceil(math.sqrt(len(hosts) * 1.5))))
        row_count = math.ceil(len(hosts) / column_count) if hosts else 0
        map_height = max(650, row_count * 150 + 100)
        map_nodes = []
        for index, host in enumerate(hosts):
            column = index % column_count
            row = index // column_count
            default_x = (
                500
                if column_count == 1
                else 130 + column * 740 / (column_count - 1)
            )
            default_y = 100 + row * 150
            online, ping_ms, ping_error = ping_host(host["address"])
            record_measurement(host["id"], online, ping_ms)
            node = dict(host)
            node.update(
                {
                    "device_icon": DEVICE_TYPES[host["device_type"]]["icon"],
                    "device_image": DEVICE_TYPES[host["device_type"]].get("image"),
                    "device_label": DEVICE_TYPES[host["device_type"]]["label"],
                    "color": host["color"],
                    "online": online,
                    "ping_ms": ping_ms,
                    "ping_error": ping_error,
                    "x": host["map_x"] if host["map_x"] is not None else default_x,
                    "y": host["map_y"] if host["map_y"] is not None else default_y,
                }
            )
            map_nodes.append(node)
        database.commit()
        nodes_by_id = {node["id"]: node for node in map_nodes}
        map_links = []
        links = database.execute(
            "SELECT id, source_host_id, target_host_id "
            "FROM host_links ORDER BY id"
        ).fetchall()
        for link in links:
            if (
                link["source_host_id"] not in nodes_by_id
                or link["target_host_id"] not in nodes_by_id
            ):
                continue
            source = nodes_by_id[link["source_host_id"]]
            target = nodes_by_id[link["target_host_id"]]
            map_links.append(
                {
                    "id": link["id"],
                    "source_id": source["id"],
                    "target_id": target["id"],
                    "source_name": source["name"],
                    "target_name": target["name"],
                    "source_x": source["x"],
                    "source_y": source["y"],
                    "target_x": target["x"],
                    "target_y": target["y"],
                    "online": source["online"] and target["online"],
                }
            )
        online_count = sum(node["online"] for node in map_nodes)
        return map_nodes, map_links, map_height, online_count

    monitor_interval = 60
    try:
        monitor_interval = max(
            5,
            int(config_value(
                "monitor_interval",
                "NETMON_MONITOR_INTERVAL_SECONDS",
                "60",
            )),
        )
    except ValueError:
        app.logger.warning(
            "NETMON_MONITOR_INTERVAL_SECONDS inválido; usando 60 segundos."
        )

    scheduler_enabled = (
        os.environ.get("NETMON_SCHEDULER") == "1"
        and not app.config.get("TESTING")
    )
    redis_url = config_value(
        "redis_url",
        "NETMON_REDIS_URL",
        "redis://127.0.0.1:6379/0",
    )
    queue_enabled = (
        config_value("queue_enabled", "NETMON_QUEUE", "0") == "1"
        and not app.config.get("TESTING")
    )
    if queue_enabled:
        validate_redis_url(redis_url)

    def enqueue_monitor_cycle() -> None:
        try:
            queue = Queue(
                "rede-monitor",
                connection=Redis.from_url(redis_url),
            )
            queue.enqueue(
                "app.run_monitor_cycle_job",
                retry=Retry(max=3, interval=[10, 30, 60]),
            )
        except (RedisError, OSError, TimeoutError, ValueError) as error:
            app.logger.error("Falha ao enfileirar ciclo: %s", error)

    app.extensions["monitor_enqueue"] = enqueue_monitor_cycle
    if scheduler_enabled:
        stop_event = threading.Event()

        def monitor_loop() -> None:
            with app.app_context():
                while True:
                    try:
                        if config_value(
                            "queue_enabled", "NETMON_QUEUE", "0"
                        ) == "1":
                            enqueue_monitor_cycle()
                        else:
                            run_monitor_cycle()
                    except Exception:
                        app.logger.exception(
                            "Falha geral no ciclo automático de monitoramento."
                        )
                    interval = max(
                        5,
                        int(config_value(
                            "monitor_interval",
                            "NETMON_MONITOR_INTERVAL_SECONDS",
                            str(monitor_interval),
                        )),
                    )
                    if stop_event.wait(interval):
                        break

        monitor_thread = threading.Thread(
            target=monitor_loop,
            name="rede-monitor-scheduler",
            daemon=True,
        )
        monitor_thread.start()
        app.extensions["monitor_scheduler"] = {
            "thread": monitor_thread,
            "stop": stop_event,
            "interval": monitor_interval,
        }

    def admin_required(view: F) -> F:
        @functools.wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if g.get("user") is None:
                return redirect(url_for("login"))
            if g.user["role"] != "admin":
                abort(403)
            return view(*args, **kwargs)

        return wrapped  # type: ignore[return-value]

    @app.get("/static/screenshots/<path:filename>")
    @admin_required
    def protected_screenshot(filename: str) -> Any:
        return send_from_directory(STATIC_FOLDER / "screenshots", filename)

    def admin_or_operator_required(view: F) -> F:
        @functools.wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if g.get("user") is None:
                return redirect(url_for("login"))
            if g.user["role"] not in {"admin", "operator"}:
                abort(403)
            return view(*args, **kwargs)

        return wrapped  # type: ignore[return-value]

    def admin_or_operator_viewer_required(view: F) -> F:
        @functools.wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if g.get("user") is None:
                return redirect(url_for("login"))
            if g.user["role"] not in {"admin", "operator", "viewer"}:
                abort(403)
            return view(*args, **kwargs)

        return wrapped  # type: ignore[return-value]

    @app.before_request
    def load_logged_in_user() -> None:
        user_id = session.get("user_id")
        g.user = (
            get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if user_id is not None
            else None
        )

    @app.get("/")
    def index() -> Any:
        if g.get("user") is None:
            return redirect(url_for("login"))
        if g.user["role"] in {"admin", "operator", "viewer"}:
            return redirect(url_for("admin"))
        return redirect(url_for("dashboard"))

    @app.get("/healthz")
    def health_check() -> Any:
        get_db().execute("SELECT 1").fetchone()
        return jsonify(status="ok")

    @app.get("/screenshots")
    @admin_required
    def screenshots_page() -> Any:
        directory = STATIC_FOLDER / "screenshots"
        directory.mkdir(parents=True, exist_ok=True)
        images = sorted(
            (
                {
                    "name": path.stem,
                    "filename": path.name,
                    "url": url_for("static", filename=f"screenshots/{path.name}"),
                }
                for path in directory.glob("*.png")
            ),
            key=lambda item: item["name"],
        )
        return render_template("screenshots.html", images=images)

    @app.post("/screenshots/capture")
    @admin_required
    def capture_screenshots() -> Any:
        admin_password = request.form.get("admin_password", "")
        if not admin_password:
            flash("Informe a senha atual do administrador.", "error")
            return redirect(url_for("screenshots_page"))
        script = Path(app.root_path) / "capture_screenshots.py"
        environment = os.environ.copy()
        environment["NETMON_CAPTURE_ADMIN_PASSWORD"] = admin_password
        try:
            result = subprocess.run(
                [sys.executable, str(script)],
                cwd=app.root_path,
                env=environment,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            app.logger.error("Falha ao iniciar captura: %s", error)
            flash("Não foi possível iniciar a captura.", "error")
            return redirect(url_for("screenshots_page"))
        if result.returncode != 0:
            app.logger.error("Falha na captura: %s", result.stderr)
            flash(
                "A captura falhou. Confirme a senha do admin e confira o log.",
                "error",
            )
        else:
            flash("Capturas salvas em static/screenshots.", "success")
        return redirect(url_for("screenshots_page"))

    @app.route("/login", methods=("GET", "POST"))
    def login() -> Any:
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            user = get_db().execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            if user is None or not check_password_hash(user["password_hash"], password):
                flash("Usuário ou senha inválidos.", "error")
            else:
                if user["totp_enabled"]:
                    session.clear()
                    session["two_factor_user_id"] = user["id"]
                    return redirect(url_for("two_factor"))
                record_audit(user["id"], "login", "Login realizado")
                session.clear()
                session["user_id"] = user["id"]
                return redirect(url_for("index"))
        return render_template("login.html")

    @app.route("/2fa", methods=("GET", "POST"))
    def two_factor() -> Any:
        user_id = session.get("two_factor_user_id")
        if user_id is None:
            return redirect(url_for("login"))
        user = get_db().execute(
            "SELECT id, totp_secret FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None or not user["totp_secret"]:
            session.pop("two_factor_user_id", None)
            return redirect(url_for("login"))
        if request.method == "POST":
            code = request.form.get("code", "").strip()
            if verify_totp(user["totp_secret"], code):
                record_audit(user["id"], "login_2fa", "Login 2FA realizado")
                session.clear()
                session["user_id"] = user["id"]
                return redirect(url_for("index"))
            flash("Código 2FA inválido.", "error")
        return render_template("two_factor.html")

    @app.route("/2fa/setup", methods=("GET", "POST"))
    @login_required
    def setup_two_factor() -> Any:
        secret = session.get("two_factor_setup_secret")
        if secret is None:
            secret = totp_secret()
            session["two_factor_setup_secret"] = secret
        if request.method == "POST":
            code = request.form.get("code", "").strip()
            if verify_totp(secret, code):
                get_db().execute(
                    "UPDATE users SET totp_secret = ?, totp_enabled = 1 "
                    "WHERE id = ?",
                    (secret, g.user["id"]),
                )
                get_db().commit()
                record_audit(g.user["id"], "2fa_enabled", "2FA ativado")
                session.pop("two_factor_setup_secret", None)
                flash("Autenticação 2FA ativada.", "success")
                return redirect(url_for("index"))
            flash("Código 2FA inválido.", "error")
        import io
        import qrcode
        uri = (
            "otpauth://totp/Rede%20Monitor:"
            f"{g.user['username']}?secret={secret}&issuer=Rede%20Monitor"
        )
        image = io.BytesIO()
        qrcode.make(uri).save(image, format="PNG")
        qr_data = base64.b64encode(image.getvalue()).decode("ascii")
        return render_template(
            "two_factor_setup.html",
            secret=secret,
            qr_data=f"data:image/png;base64,{qr_data}",
            totp_enabled=bool(g.user["totp_enabled"]),
        )

    @app.post("/2fa/disable")
    @login_required
    def disable_two_factor() -> Any:
        password = request.form.get("password", "")
        code = request.form.get("code", "").strip()
        user = get_db().execute(
            "SELECT password_hash, totp_secret FROM users WHERE id = ?",
            (g.user["id"],),
        ).fetchone()
        if (
            user is None
            or not check_password_hash(user["password_hash"], password)
            or not verify_totp(user["totp_secret"], code)
        ):
            flash("Senha ou código 2FA inválido.", "error")
        else:
            get_db().execute(
                "UPDATE users SET totp_secret = NULL, totp_enabled = 0 "
                "WHERE id = ?",
                (g.user["id"],),
            )
            get_db().commit()
            record_audit(g.user["id"], "2fa_disabled", "2FA desativado")
            flash("Autenticação 2FA desativada.", "success")
        return redirect(url_for("index"))

    @app.route("/forgot", methods=("GET", "POST"))
    def forgot_password() -> Any:
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            user = get_db().execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()
            if user is not None:
                token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                expires_at = (
                    datetime.now(timezone.utc) + timedelta(minutes=30)
                ).isoformat()
                get_db().execute(
                    "INSERT INTO password_reset_tokens "
                    "(token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                    (token_hash, user["id"], expires_at),
                )
                get_db().commit()
                record_audit(user["id"], "password_reset_requested", "Link solicitado")
                reset_url = url_for(
                    "reset_password", token=token, _external=True
                )
                app.extensions["send_email_alert"](
                    "Rede Monitor: redefinição de senha",
                    f"Use este link em até 30 minutos:\n{reset_url}",
                )
            flash(
                "Se o usuário existir, um e-mail de redefinição será enviado.",
                "success",
            )
            return redirect(url_for("login"))
        return render_template("forgot.html")

    @app.route("/reset/<token>", methods=("GET", "POST"))
    def reset_password(token: str) -> Any:
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        reset = get_db().execute(
            "SELECT user_id, expires_at, used_at FROM password_reset_tokens "
            "WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        valid = reset is not None and reset["used_at"] is None
        if valid:
            expires_at = datetime.fromisoformat(reset["expires_at"])
            valid = expires_at > datetime.now(timezone.utc)
        if not valid:
            abort(400, description="Link de redefinição inválido ou expirado.")
        if request.method == "POST":
            password = request.form.get("password", "")
            if len(password) < 12:
                flash("A senha deve ter pelo menos 12 caracteres.", "error")
            else:
                get_db().execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (generate_password_hash(password), reset["user_id"]),
                )
                get_db().execute(
                    "UPDATE password_reset_tokens SET used_at = CURRENT_TIMESTAMP "
                    "WHERE token_hash = ?",
                    (token_hash,),
                )
                get_db().commit()
                record_audit(reset["user_id"], "password_reset", "Senha redefinida")
                flash("Senha redefinida.", "success")
                return redirect(url_for("login"))
        return render_template("reset.html")

    @app.post("/logout")
    @login_required
    def logout() -> Any:
        record_audit(g.user["id"], "logout", "Logout realizado")
        session.clear()
        return redirect(url_for("login"))

    @app.get("/dashboard")
    @login_required
    def dashboard() -> Any:
        if g.user["role"] != "client":
            return redirect(url_for("admin"))
        hosts = get_db().execute(
            "SELECT id, name, address, device_type, color FROM hosts "
            "WHERE user_id = ? ORDER BY name",
            (g.user["id"],),
        ).fetchall()
        monitored_hosts = []
        database = get_db()
        for host in hosts:
            result = check_host(host["address"])
            open_ports = (
                sum(port["is_open"] for port in result["ports"])
                if result["ports"]
                else None
            )
            record_measurement(
                host["id"], result["online"], result["ping_ms"], open_ports
            )
            record_port_measurements(host["id"], result["ports"])
            monitored_hosts.append(
                {
                    "id": host["id"],
                    "name": host["name"],
                    "address": host["address"],
                    "device_icon": DEVICE_TYPES[host["device_type"]]["icon"],
                    "device_image": DEVICE_TYPES[host["device_type"]].get("image"),
                    "device_label": DEVICE_TYPES[host["device_type"]]["label"],
                    "color": host["color"],
                    **result,
                }
            )
        database.commit()
        return render_template("dashboard.html", hosts=monitored_hosts)

    @app.get("/overview")
    @admin_or_operator_viewer_required
    def overview() -> Any:
        database = get_db()
        hosts = database.execute(
            """
            SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                   hosts.color, host_alert_states.last_online
            FROM hosts LEFT JOIN host_alert_states
              ON host_alert_states.host_id = hosts.id
            ORDER BY hosts.name
            """
        ).fetchall()
        host_ids = [host["id"] for host in hosts]
        sensors = []
        if host_ids:
            placeholders = ",".join("?" for _ in host_ids)
            sensors = database.execute(
                f"""
                SELECT sensors.id, sensors.host_id, sensors.metric,
                       sensors.status, sensors.value, sensors.updated_at,
                       hosts.name AS host_name
                FROM sensors JOIN hosts ON hosts.id = sensors.host_id
                WHERE sensors.host_id IN ({placeholders})
                ORDER BY
                  CASE sensors.status
                    WHEN 'down' THEN 1
                    WHEN 'warning' THEN 2
                    WHEN 'unknown' THEN 3
                    WHEN 'paused' THEN 4
                    ELSE 5
                  END,
                  sensors.updated_at DESC
                """,
                host_ids,
            ).fetchall()
        host_up = sum(host["last_online"] == 1 for host in hosts)
        host_down = sum(host["last_online"] == 0 for host in hosts)
        host_unknown = len(hosts) - host_up - host_down
        sensor_counts = {
            status: sum(sensor["status"] == status for sensor in sensors)
            for status in ("up", "warning", "down", "paused", "unknown")
        }
        critical_hosts = [
            host for host in hosts if host["last_online"] == 0
        ]
        return render_template(
            "overview.html",
            section="overview",
            hosts=hosts,
            sensors=sensors,
            host_up=host_up,
            host_down=host_down,
            host_unknown=host_unknown,
            sensor_counts=sensor_counts,
            critical_hosts=critical_hosts[:8],
            recent_sensors=sensors[:10],
        )

    @app.get("/mapa")
    @login_required
    def network_map_page() -> Any:
        database = get_db()
        if g.user["role"] in {"admin", "operator", "viewer"}:
            hosts = database.execute(
                """
                SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                       hosts.color,
                       hosts.map_x, hosts.map_y, users.username
                FROM hosts JOIN users ON users.id = hosts.user_id
                ORDER BY users.username, hosts.name
                """
            ).fetchall()
        else:
            hosts = database.execute(
                """
                SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                       hosts.color,
                       hosts.map_x, hosts.map_y, users.username
                FROM hosts JOIN users ON users.id = hosts.user_id
                WHERE hosts.user_id = ?
                ORDER BY hosts.name
                """,
                (g.user["id"],),
            ).fetchall()
        map_nodes, map_links, map_height, online_count = build_map_view(hosts)
        return render_template(
            "mapa.html",
            map_nodes=map_nodes,
            map_links=map_links,
            map_height=map_height,
            online_count=online_count,
            editable=False,
        )

    @app.get("/history/<int:host_id>")
    @login_required
    def host_history(host_id: int) -> Any:
        database = get_db()
        host = database.execute(
            "SELECT id, name, address, device_type, user_id FROM hosts WHERE id = ?",
            (host_id,),
        ).fetchone()
        if host is None:
            abort(404)
        if g.user["role"] == "client" and host["user_id"] != g.user["id"]:
            abort(403)
        measurement_rows = database.execute(
            """
            SELECT checked_at, online, ping_ms, open_ports
            FROM measurements
            WHERE host_id = ?
            ORDER BY checked_at DESC, id DESC
            LIMIT 100
            """,
            (host_id,),
        ).fetchall()
        port_rows = database.execute(
            """
            SELECT port, is_open, checked_at
            FROM port_measurements
            WHERE host_id = ?
            ORDER BY checked_at DESC, id DESC
            LIMIT 500
            """,
            (host_id,),
        ).fetchall()
        port_history = {}
        for row in port_rows:
            port_history.setdefault(row["port"], []).append(dict(row))
        measurements = [
            dict(row) for row in reversed(measurement_rows)
        ]
        return render_template(
            "history.html",
            host={
                "id": host["id"],
                "name": host["name"],
                "address": host["address"],
                "device_label": DEVICE_TYPES[host["device_type"]]["label"],
            },
            measurements=measurements,
            port_history=port_history,
        )

    @app.get("/sensor/history/<int:sensor_id>")
    @login_required
    def sensor_history(sensor_id: int) -> Any:
        database = get_db()
        sensor = database.execute(
            """
            SELECT sensors.id, sensors.host_id, sensors.metric, sensors.protocol,
                   sensors.status, sensors.value, sensors.updated_at,
                   hosts.name AS host_name, hosts.address, hosts.user_id
            FROM sensors JOIN hosts ON hosts.id = sensors.host_id
            WHERE sensors.id = ?
            """,
            (sensor_id,),
        ).fetchone()
        if sensor is None:
            abort(404)
        if g.user["role"] == "client" and sensor["user_id"] != g.user["id"]:
            abort(403)
        rows = database.execute(
            """
            SELECT checked_at, value, status
            FROM sensor_measurements
            WHERE sensor_id = ?
            ORDER BY checked_at DESC, id DESC
            LIMIT 500
            """,
            (sensor_id,),
        ).fetchall()
        measurements = [dict(row) for row in reversed(rows)]
        return render_template(
            "sensor_history.html",
            sensor=dict(sensor),
            measurements=measurements,
        )

    @app.get("/audit")
    @admin_required
    def audit_page() -> Any:
        logs = get_db().execute(
            """
            SELECT audit_logs.id, audit_logs.action, audit_logs.details,
                   audit_logs.created_at, users.username
            FROM audit_logs LEFT JOIN users ON users.id = audit_logs.user_id
            ORDER BY audit_logs.created_at DESC, audit_logs.id DESC
            LIMIT 200
            """
        ).fetchall()
        return render_template("audit.html", logs=logs)

    @app.get("/export/<format>")
    @login_required
    def export_data(format: str) -> Any:
        if format not in {"csv", "json", "pdf"}:
            abort(404)
        database = get_db()
        if g.user["role"] in {"admin", "operator", "viewer"}:
            hosts = database.execute(
                """
                SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                       hosts.color,
                       users.username
                FROM hosts JOIN users ON users.id = hosts.user_id
                ORDER BY users.username, hosts.name
                """
            ).fetchall()
        else:
            hosts = database.execute(
                """
                SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                       users.username
                FROM hosts JOIN users ON users.id = hosts.user_id
                WHERE hosts.user_id = ?
                ORDER BY hosts.name
                """,
                (g.user["id"],),
            ).fetchall()
        rows = []
        for host in hosts:
            measurements = database.execute(
                """
                SELECT online, ping_ms
                FROM measurements
                WHERE host_id = ?
                ORDER BY checked_at DESC, id DESC
                LIMIT 100
                """,
                (host["id"],),
            ).fetchall()
            latencies = [
                row["ping_ms"] for row in measurements if row["ping_ms"] is not None
            ]
            online_count = sum(row["online"] for row in measurements)
            rows.append(
                {
                    "name": host["name"],
                    "address": host["address"],
                    "device_type": host["device_type"],
                    "client": host["username"],
                    "latest_online": (
                        bool(measurements[0]["online"]) if measurements else None
                    ),
                    "uptime": (
                        round(online_count / len(measurements) * 100, 1)
                        if measurements
                        else None
                    ),
                    "average_latency": (
                        round(sum(latencies) / len(latencies), 1)
                        if latencies
                        else None
                    ),
                    "maximum_latency": max(latencies) if latencies else None,
                    "measurements": len(measurements),
                }
            )
        if format == "json":
            response = jsonify(rows)
            response.headers["Content-Disposition"] = (
                "attachment; filename=rede-monitor.json"
            )
            return response
        if format == "csv":
            output = io.StringIO(newline="")
            writer = csv.DictWriter(output, fieldnames=rows[0].keys() if rows else [
                "name", "address", "device_type", "client", "latest_online",
                "uptime", "average_latency", "maximum_latency", "measurements",
            ])
            writer.writeheader()
            writer.writerows(rows)
            return Response(
                output.getvalue(),
                mimetype="text/csv",
                headers={
                    "Content-Disposition": "attachment; filename=rede-monitor.csv"
                },
            )
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle
        output = io.BytesIO()
        document = SimpleDocTemplate(
            output,
            pagesize=landscape(A4),
            title="Rede Monitor",
        )
        headers = [
            "Equipamento", "Endereço", "Tipo", "Cliente", "Estado",
            "Uptime", "Média", "Pico", "Consultas",
        ]
        table_rows = [headers]
        for row in rows:
            table_rows.append([
                row["name"],
                row["address"],
                row["device_type"],
                row["client"],
                "ONLINE" if row["latest_online"] else "OFFLINE",
                f"{row['uptime']}%" if row["uptime"] is not None else "—",
                f"{row['average_latency']} ms"
                if row["average_latency"] is not None else "—",
                f"{row['maximum_latency']} ms"
                if row["maximum_latency"] is not None else "—",
                row["measurements"],
            ])
        table = Table(table_rows, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1d2b45")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        document.build([table])
        return Response(
            output.getvalue(),
            mimetype="application/pdf",
            headers={
                "Content-Disposition": "attachment; filename=rede-monitor.pdf"
            },
        )

    @app.get("/health")
    @login_required
    def health_dashboard() -> Any:
        database = get_db()
        if g.user["role"] in {"admin", "operator", "viewer"}:
            hosts = database.execute(
                """
                SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                       users.username
                FROM hosts JOIN users ON users.id = hosts.user_id
                ORDER BY users.username, hosts.name
                """
            ).fetchall()
        else:
            hosts = database.execute(
                """
                SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                       users.username
                FROM hosts JOIN users ON users.id = hosts.user_id
                WHERE hosts.user_id = ?
                ORDER BY hosts.name
                """,
                (g.user["id"],),
            ).fetchall()
        host_health = []
        all_online = 0
        all_measurements = 0
        all_latencies = []
        current_online = 0
        critical_offline = 0
        total_downtime = 0.0

        def calculate_downtime(measurements: list[sqlite3.Row]) -> float:
            offline_since = None
            downtime = 0.0
            now = datetime.now(timezone.utc)
            for row in reversed(measurements):
                timestamp = datetime.fromisoformat(
                    row["checked_at"].replace("Z", "+00:00")
                )
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=timezone.utc)
                if not row["online"] and offline_since is None:
                    offline_since = timestamp
                elif row["online"] and offline_since is not None:
                    downtime += (timestamp - offline_since).total_seconds()
                    offline_since = None
            if offline_since is not None:
                downtime += (now - offline_since).total_seconds()
            return max(0.0, downtime)

        def format_downtime(seconds: float) -> str:
            if seconds < 60:
                return f"{int(seconds)} s"
            if seconds < 3600:
                return f"{round(seconds / 60, 1)} min"
            return f"{round(seconds / 3600, 1)} h"

        for host in hosts:
            measurements = database.execute(
                """
                SELECT checked_at, online, ping_ms
                FROM measurements
                WHERE host_id = ?
                ORDER BY checked_at DESC, id DESC
                LIMIT 100
                """,
                (host["id"],),
            ).fetchall()
            online_count = sum(row["online"] for row in measurements)
            measurement_count = len(measurements)
            latencies = [
                row["ping_ms"] for row in measurements if row["ping_ms"] is not None
            ]
            latest_online = bool(measurements[0]["online"]) if measurements else False
            if latest_online:
                current_online += 1
            if (
                not latest_online
                and host["device_type"] in {"router", "mikrotik", "server"}
            ):
                critical_offline += 1
            all_online += online_count
            all_measurements += measurement_count
            all_latencies.extend(latencies)
            downtime = calculate_downtime(measurements)
            total_downtime += downtime
            host_health.append(
                {
                    "id": host["id"],
                    "name": host["name"],
                    "address": host["address"],
                    "username": host["username"],
                    "device_type": host["device_type"],
                    "latest_online": latest_online,
                    "measurement_count": measurement_count,
                    "uptime": (
                        round(online_count / measurement_count * 100, 1)
                        if measurement_count
                        else None
                    ),
                    "average_latency": (
                        round(sum(latencies) / len(latencies), 1)
                        if latencies
                        else None
                    ),
                    "maximum_latency": max(latencies) if latencies else None,
                    "critical": host["device_type"] in {"router", "mikrotik", "server"},
                    "downtime_text": format_downtime(downtime),
                }
            )
        summary = {
            "total_hosts": len(hosts),
            "current_online": current_online,
            "current_offline": len(hosts) - current_online,
            "uptime": (
                round(all_online / all_measurements * 100, 1)
                if all_measurements
                else None
            ),
            "average_latency": (
                round(sum(all_latencies) / len(all_latencies), 1)
                if all_latencies
                else None
            ),
            "maximum_latency": max(all_latencies) if all_latencies else None,
            "critical_offline": critical_offline,
            "downtime_text": format_downtime(total_downtime),
        }
        return render_template(
            "health.html",
            summary=summary,
            host_health=host_health,
        )

    def build_admin_context(include_map: bool) -> dict[str, Any]:
        database = get_db()
        clients = database.execute(
            "SELECT id, username FROM users WHERE role = 'client' ORDER BY username"
        ).fetchall()
        staff_users = database.execute(
            "SELECT id, username, role, totp_enabled FROM users "
            "WHERE role IN ('admin', 'operator', 'viewer') ORDER BY username"
        ).fetchall()
        clients_with_hosts = database.execute(
            """
            SELECT users.id, users.username,
                   COUNT(hosts.id) AS host_count
            FROM users LEFT JOIN hosts ON hosts.user_id = users.id
            WHERE users.role = 'client'
            GROUP BY users.id, users.username
            ORDER BY users.username
            """
        ).fetchall()
        audit_logs = database.execute(
            """
            SELECT audit_logs.id, audit_logs.action, audit_logs.details,
                   audit_logs.created_at, users.username
            FROM audit_logs LEFT JOIN users ON users.id = audit_logs.user_id
            ORDER BY audit_logs.created_at DESC, audit_logs.id DESC
            LIMIT 20
            """
        ).fetchall()
        hosts = database.execute(
            """
            SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                   hosts.color,
                   hosts.map_x, hosts.map_y, users.username
            FROM hosts JOIN users ON users.id = hosts.user_id
            ORDER BY users.username, hosts.name
            """
        ).fetchall()
        if include_map:
            map_nodes, map_links, map_height, online_count = build_map_view(hosts)
        else:
            map_nodes, map_links, map_height, online_count = [], [], 650, 0
        telegram_configured = bool(
            os.environ.get("NETMON_TELEGRAM_BOT_TOKEN", "").strip()
            and os.environ.get("NETMON_TELEGRAM_CHAT_ID", "").strip()
        )
        email_configured = bool(
            os.environ.get("NETMON_SMTP_HOST", "").strip()
            and os.environ.get("NETMON_SMTP_FROM", "").strip()
            and os.environ.get("NETMON_SMTP_TO", "").strip()
        )
        return {
            "clients": clients,
            "hosts": hosts,
            "device_types": DEVICE_TYPES,
            "map_nodes": map_nodes,
            "map_links": map_links,
            "map_height": map_height,
            "online_count": online_count,
            "scheduler_enabled": scheduler_enabled,
            "scheduler_interval": monitor_interval,
            "queue_enabled": queue_enabled,
            "telegram_configured": telegram_configured,
            "email_configured": email_configured,
            "staff_users": staff_users,
            "clients_with_hosts": clients_with_hosts,
            "audit_logs": audit_logs,
            "editable": g.user["role"] in {"admin", "operator"},
        }

    def render_admin_section(section: str) -> Any:
        context = build_admin_context(include_map=section == "map")
        context["section"] = section
        context["section_title"] = {
            "map": "Mapa administrativo",
            "register": "Cadastrar",
            "users": "Usuários",
            "inventory": "Equipamentos cadastrados",
        }[section]
        return render_template("admin.html", **context)

    @app.get("/admin")
    @admin_or_operator_viewer_required
    def admin() -> Any:
        return redirect(url_for("admin_map"))

    @app.get("/admin/config")
    @admin_required
    def admin_config() -> Any:
        settings = {
            key: read_setting(key)
            for key in (
                "telegram_token",
                "telegram_chat_id",
                "smtp_host",
                "smtp_port",
                "smtp_from",
                "smtp_to",
                "smtp_user",
                "smtp_password",
                "smtp_tls",
                "smtp_ssl",
                "monitor_interval",
                "queue_enabled",
                "redis_url",
                "snmp_community",
                "routeros_user",
                "routeros_password",
                "routeros_ssh_user",
                "routeros_ssh_password",
                "webhook_url",
                "system_name",
                "system_logo",
            )
        }
        return render_template(
            "config.html",
            settings=settings,
            section="config",
            section_title="Configurações",
        )

    @app.post("/admin/config")
    @admin_required
    def save_admin_config() -> Any:
        fields = (
            "telegram_chat_id",
            "smtp_host",
            "smtp_port",
            "smtp_from",
            "smtp_to",
            "smtp_user",
            "monitor_interval",
            "redis_url",
            "snmp_community",
            "routeros_user",
            "routeros_ssh_user",
            "webhook_url",
        )
        database = get_db()
        for key in fields:
            value = request.form.get(key, "").strip()
            database.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
                "updated_at = CURRENT_TIMESTAMP",
                (key, value),
            )
        secret_fields = (
            "telegram_token",
            "smtp_password",
            "routeros_password",
            "routeros_ssh_password",
        )
        system_name = request.form.get("system_name", "").strip()
        if system_name:
            database.execute(
                "INSERT INTO settings (key, value) VALUES ('system_name', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
                "updated_at = CURRENT_TIMESTAMP",
                (system_name,),
            )
        uploaded_logo = request.files.get("system_logo")
        if uploaded_logo is not None and uploaded_logo.filename:
            suffix = Path(uploaded_logo.filename).suffix.lower()
            if suffix not in {".png", ".jpg", ".jpeg", ".webp"}:
                flash("Use PNG, JPG ou WebP para o logo.", "error")
                return redirect(url_for("admin_config"))
            BRANDING_FOLDER.mkdir(parents=True, exist_ok=True)
            filename = f"{uuid.uuid4().hex}_{secure_filename(uploaded_logo.filename)}"
            uploaded_logo.save(BRANDING_FOLDER / filename)
            database.execute(
                "INSERT INTO settings (key, value) VALUES ('system_logo', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
                "updated_at = CURRENT_TIMESTAMP",
                (filename,),
            )
        if request.form.get("clear_system_logo") == "1" and not uploaded_logo:
            database.execute(
                "DELETE FROM settings WHERE key = 'system_logo'"
            )
        for key in secret_fields:
            value = request.form.get(key, "")
            clear = request.form.get(f"clear_{key}") == "1"
            if clear:
                database.execute("DELETE FROM settings WHERE key = ?", (key,))
            elif value:
                database.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
                    "updated_at = CURRENT_TIMESTAMP",
                    (key, value),
                )
        database.execute(
            "INSERT INTO settings (key, value) VALUES ('smtp_tls', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
            "updated_at = CURRENT_TIMESTAMP",
            ("1" if request.form.get("smtp_tls") == "1" else "0",),
        )
        database.execute(
            "INSERT INTO settings (key, value) VALUES ('smtp_ssl', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
            "updated_at = CURRENT_TIMESTAMP",
            ("1" if request.form.get("smtp_ssl") == "1" else "0",),
        )
        database.execute(
            "INSERT INTO settings (key, value) VALUES ('queue_enabled', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
            "updated_at = CURRENT_TIMESTAMP",
            ("1" if request.form.get("queue_enabled") == "1" else "0",),
        )
        database.commit()
        record_audit(g.user["id"], "save_config", "Configurações atualizadas")
        flash("Configurações salvas.", "success")
        return redirect(url_for("admin_config"))

    @app.get("/admin/map")
    @admin_or_operator_viewer_required
    def admin_map() -> Any:
        return render_admin_section("map")

    @app.get("/admin/register")
    @admin_or_operator_required
    def admin_register() -> Any:
        return render_admin_section("register")

    @app.get("/admin/users")
    @admin_required
    def admin_users() -> Any:
        return render_admin_section("users")

    @app.get("/admin/inventory")
    @admin_or_operator_viewer_required
    def admin_inventory() -> Any:
        return render_admin_section("inventory")

    @app.get("/admin/sensors")
    @admin_or_operator_viewer_required
    def admin_sensors() -> Any:
        database = get_db()
        hosts = database.execute(
            "SELECT id, name, address FROM hosts ORDER BY name"
        ).fetchall()
        sensors = database.execute(
            """
            SELECT sensors.id, sensors.host_id, hosts.name, hosts.address,
                   sensors.protocol, sensors.metric, sensors.oid_or_command,
                   sensors.warning_value, sensors.critical_value,
                   sensors.status, sensors.value, sensors.updated_at
            FROM sensors JOIN hosts ON hosts.id = sensors.host_id
            ORDER BY hosts.name, sensors.metric
            """
        ).fetchall()
        dependencies = database.execute(
            """
            SELECT parent_host_id, child_host_id,
                   parent.name AS parent_name, child.name AS child_name
            FROM host_dependencies
            JOIN hosts parent ON parent.id = parent_host_id
            JOIN hosts child ON child.id = child_host_id
            """
        ).fetchall()
        return render_template(
            "admin.html",
            section="sensors",
            section_title="Sensores avançados",
            hosts=hosts,
            sensors=sensors,
            dependencies=dependencies,
        )

    @app.get("/noc")
    @admin_or_operator_viewer_required
    def noc_page() -> Any:
        database = get_db()
        hosts = database.execute(
            """
            SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                   hosts.color, hosts.map_x, hosts.map_y, users.username,
                   host_alert_states.last_open_ports,
                   host_alert_states.updated_at AS last_checked
            FROM hosts JOIN users ON users.id = hosts.user_id
            LEFT JOIN host_alert_states
              ON host_alert_states.host_id = hosts.id
            ORDER BY users.username, hosts.name
            """
        ).fetchall()
        map_nodes, _map_links, _map_height, _online_count = build_map_view(hosts)
        for node in map_nodes:
            raw_ports = node.get("last_open_ports")
            try:
                node["open_ports"] = (
                    sorted(json.loads(raw_ports)) if raw_ports else []
                )
            except (json.JSONDecodeError, TypeError):
                app.logger.warning(
                    "Portas abertas inválidas no equipamento %s.",
                    node["id"],
                )
                node["open_ports"] = []
        sensors = database.execute(
            """
            SELECT host_id, metric, status, value
            FROM sensors
            ORDER BY host_id, metric
            """
        ).fetchall()
        sensors_by_host = {}
        for sensor in sensors:
            sensors_by_host.setdefault(sensor["host_id"], []).append(dict(sensor))
        sensor_counts = {
            status: sum(sensor["status"] == status for sensor in sensors)
            for status in ("up", "warning", "down", "paused", "unknown")
        }
        online_count = sum(node["online"] for node in map_nodes)
        positions = {
            row["host_id"]: {"x": row["x"], "y": row["y"]}
            for row in database.execute(
                "SELECT host_id, x, y FROM noc_positions"
            ).fetchall()
        }
        floorplan = database.execute(
            "SELECT filename FROM noc_floorplans ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return render_template(
            "noc.html",
            map_nodes=map_nodes,
            sensors_by_host=sensors_by_host,
            positions=positions,
            floorplan=floorplan["filename"] if floorplan else None,
            noc_summary={
                "online": online_count,
                "offline": len(map_nodes) - online_count,
                "warning": sensor_counts["warning"],
                "down": sensor_counts["down"],
                "paused": sensor_counts["paused"],
            },
        )

    @app.post("/noc/floorplan")
    @admin_or_operator_required
    def upload_noc_floorplan() -> Any:
        uploaded = request.files.get("floorplan")
        if uploaded is None or not uploaded.filename:
            flash("Selecione uma imagem de planta.", "error")
            return redirect(url_for("noc_page"))
        suffix = Path(uploaded.filename).suffix.lower()
        if suffix not in {".png", ".jpg", ".jpeg", ".webp"}:
            flash("Use PNG, JPG ou WebP.", "error")
            return redirect(url_for("noc_page"))
        NOC_FOLDER.mkdir(parents=True, exist_ok=True)
        filename = f"{uuid.uuid4().hex}_{secure_filename(uploaded.filename)}"
        uploaded.save(NOC_FOLDER / filename)
        database = get_db()
        database.execute(
            "INSERT INTO noc_floorplans (filename) VALUES (?)", (filename,)
        )
        database.commit()
        record_audit(g.user["id"], "upload_noc_floorplan", filename)
        flash("Planta enviada.", "success")
        return redirect(url_for("noc_page"))

    @app.get("/noc/floorplan/<path:filename>")
    @login_required
    def noc_floorplan(filename: str) -> Any:
        return send_from_directory(NOC_FOLDER, filename)

    @app.post("/noc/position")
    @admin_or_operator_required
    def update_noc_position() -> Any:
        try:
            host_id = int(request.form.get("host_id", ""))
            x = float(request.form.get("x", ""))
            y = float(request.form.get("y", ""))
        except ValueError:
            return jsonify(error="Posição inválida."), 400
        if not 0 <= x <= 100 or not 0 <= y <= 100:
            return jsonify(error="Posição fora dos limites."), 400
        database = get_db()
        database.execute(
            "INSERT INTO noc_positions (host_id, x, y) VALUES (?, ?, ?) "
            "ON CONFLICT(host_id) DO UPDATE SET x=excluded.x, y=excluded.y, "
            "updated_at=CURRENT_TIMESTAMP",
            (host_id, x, y),
        )
        database.commit()
        return jsonify(success=True)

    @app.post("/admin/sensors")
    @admin_or_operator_required
    def create_sensor() -> Any:
        host_id = request.form.get("host_id", "")
        protocol = request.form.get("protocol", "")
        preset = request.form.get("preset", "custom")
        metric = request.form.get("metric", "").strip()
        oid_or_command = request.form.get("oid_or_command", "").strip()
        interface_index = request.form.get("interface_index", "").strip()
        interface_name = request.form.get("interface_name", "").strip()
        warning = request.form.get("warning_value", "")
        critical = request.form.get("critical_value", "")
        if protocol not in {"snmp_v2c", "routeros_api", "routeros_ssh"}:
            flash("Selecione um protocolo válido.", "error")
            return redirect(url_for("admin_sensors"))

        if preset != "custom":
            if preset in MIKROTIK_SNMP_PRESETS:
                oid_or_command = MIKROTIK_SNMP_PRESETS[preset]["oid"].replace(
                    "{index}", interface_index
                )
                metric = metric or MIKROTIK_SNMP_PRESETS[preset]["label"]
            elif preset in ROUTEROS_COMMAND_PRESETS:
                oid_or_command = ROUTEROS_COMMAND_PRESETS[preset]["command"].replace(
                    "{interface}", interface_name or "ether1"
                )
                metric = metric or ROUTEROS_COMMAND_PRESETS[preset]["label"]
            else:
                flash("Preset inválido.", "error")
                return redirect(url_for("admin_sensors"))
        if preset in {
            "if_in_octets",
            "if_out_octets",
            "if_oper_status",
        } and not interface_index:
            flash("Informe o índice da interface SNMP.", "error")
            return redirect(url_for("admin_sensors"))
        if not metric:
            flash("Informe a métrica.", "error")
            return redirect(url_for("admin_sensors"))
        if not oid_or_command:
            flash("Informe OID ou comando.", "error")
            return redirect(url_for("admin_sensors"))
        try:
            warning_value = float(warning) if warning else None
            critical_value = float(critical) if critical else None
        except ValueError:
            flash("Thresholds devem ser números.", "error")
            return redirect(url_for("admin_sensors"))
        get_db().execute(
            "INSERT INTO sensors "
            "(host_id, protocol, metric, oid_or_command, warning_value, critical_value) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (host_id, protocol, metric, oid_or_command, warning_value, critical_value),
        )
        get_db().commit()
        record_audit(g.user["id"], "create_sensor", f"{host_id} · {metric}")
        flash("Sensor criado.", "success")
        return redirect(url_for("admin_sensors"))

    @app.post("/admin/sensors/mikrotik-template")
    @admin_or_operator_required
    def create_mikrotik_template() -> Any:
        host_id = request.form.get("host_id", "")
        interface_index = request.form.get("interface_index", "").strip()
        interface_name = request.form.get("interface_name", "").strip()
        try:
            host_id_int = int(host_id)
        except ValueError:
            flash("Selecione um equipamento.", "error")
            return redirect(url_for("admin_sensors"))
        host = get_db().execute(
            "SELECT device_type FROM hosts WHERE id = ?", (host_id_int,)
        ).fetchone()
        if host is None or host["device_type"] != "mikrotik":
            flash("Selecione um equipamento MikroTik.", "error")
            return redirect(url_for("admin_sensors"))
        if not interface_index or not interface_name:
            flash("Informe índice SNMP e nome da interface RouterOS.", "error")
            return redirect(url_for("admin_sensors"))
        rows = [
            ("snmp_v2c", "Uptime", "1.3.6.1.2.1.1.3.0", None, None),
            ("snmp_v2c", "CPU load", "1.3.6.1.4.1.14988.1.1.3.11.0", 80.0, 90.0),
            ("snmp_v2c", "Memória livre", "1.3.6.1.4.1.14988.1.1.3.10.0", None, None),
            ("snmp_v2c", "Memória total", "1.3.6.1.4.1.14988.1.1.3.7.0", None, None),
            ("snmp_v2c", "Tensão core", "1.3.6.1.4.1.14988.1.1.3.1.0", None, None),
            ("snmp_v2c", "Corrente", "1.3.6.1.4.1.14988.1.1.3.3.0", None, None),
            ("snmp_v2c", "Entrada interface", f"1.3.6.1.2.1.31.1.1.1.6.{interface_index}", None, None),
            ("snmp_v2c", "Saída interface", f"1.3.6.1.2.1.31.1.1.1.10.{interface_index}", None, None),
            ("snmp_v2c", "Estado interface", f"1.3.6.1.2.1.2.2.1.8.{interface_index}", None, None),
            ("routeros_api", "CPU API", "/system/resource/print", 80.0, 90.0),
            ("routeros_api", "RAM API", "/system/resource/print", None, None),
            ("routeros_api", "Tráfego interface API", f"/interface/monitor-traffic interface={interface_name} once", None, None),
            ("routeros_ssh", "CPU SSH", "/system resource print", 80.0, 90.0),
            ("routeros_ssh", "RAM SSH", "/system resource print", None, None),
            ("routeros_ssh", "Tráfego interface SSH", f"/interface monitor-traffic {interface_name} once", None, None),
        ]
        database = get_db()
        for protocol, metric, oid_or_command, warning, critical in rows:
            database.execute(
                """
                INSERT INTO sensors
                (host_id, protocol, metric, oid_or_command, warning_value, critical_value)
                SELECT ?, ?, ?, ?, ?, ?
                WHERE NOT EXISTS (
                    SELECT 1 FROM sensors
                    WHERE host_id = ? AND protocol = ? AND metric = ?
                      AND oid_or_command = ?
                )
                """,
                (
                    host_id_int, protocol, metric, oid_or_command, warning, critical,
                    host_id_int, protocol, metric, oid_or_command,
                ),
            )
        database.commit()
        record_audit(
            g.user["id"],
            "create_mikrotik_template",
            f"{host_id_int} · {interface_name}",
        )
        flash("Template MikroTik completo criado.", "success")
        return redirect(url_for("admin_sensors"))

    @app.post("/admin/sensors/<int:sensor_id>/delete")
    @admin_or_operator_required
    def delete_sensor(sensor_id: int) -> Any:
        get_db().execute("DELETE FROM sensors WHERE id = ?", (sensor_id,))
        get_db().commit()
        record_audit(g.user["id"], "delete_sensor", str(sensor_id))
        flash("Sensor excluído.", "success")
        return redirect(url_for("admin_sensors"))

    @app.post("/admin/dependencies")
    @admin_or_operator_required
    def create_dependency() -> Any:
        parent_id = request.form.get("parent_host_id", "")
        child_id = request.form.get("child_host_id", "")
        if parent_id == child_id:
            flash("Pai e filho devem ser equipamentos diferentes.", "error")
            return redirect(url_for("admin_sensors"))
        try:
            get_db().execute(
                "INSERT INTO host_dependencies "
                "(parent_host_id, child_host_id) VALUES (?, ?)",
                (parent_id, child_id),
            )
            get_db().commit()
            flash("Dependência criada.", "success")
        except sqlite3.IntegrityError:
            get_db().rollback()
            flash("Dependência já existe ou equipamento inválido.", "error")
        return redirect(url_for("admin_sensors"))

    @app.post("/admin/clients")
    @admin_or_operator_required
    def create_client() -> Any:
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not 3 <= len(username) <= 64:
            flash("O usuário deve ter entre 3 e 64 caracteres.", "error")
        elif len(password) < 12:
            flash("A senha deve ter pelo menos 12 caracteres.", "error")
        else:
            try:
                get_db().execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                    (username, generate_password_hash(password), "client"),
                )
                get_db().commit()
                record_audit(g.user["id"], "create_client", username)
                flash("Cliente criado.", "success")
            except sqlite3.IntegrityError:
                get_db().rollback()
                flash("Esse usuário já existe.", "error")
        return redirect(url_for("admin"))

    @app.post("/admin/users")
    @admin_required
    def create_staff_user() -> Any:
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        if not 3 <= len(username) <= 64:
            flash("O usuário deve ter entre 3 e 64 caracteres.", "error")
        elif len(password) < 12:
            flash("A senha deve ter pelo menos 12 caracteres.", "error")
        elif role not in {"admin", "operator", "viewer"}:
            flash("Selecione um papel válido.", "error")
        else:
            try:
                get_db().execute(
                    "INSERT INTO users (username, password_hash, role) "
                    "VALUES (?, ?, ?)",
                    (username, generate_password_hash(password), role),
                )
                get_db().commit()
                record_audit(g.user["id"], "create_staff", f"{username} · {role}")
                flash("Usuário administrativo criado.", "success")
            except sqlite3.IntegrityError:
                get_db().rollback()
                flash("Usuário já existe.", "error")
        return redirect(url_for("admin"))

    @app.post("/admin/users/<int:user_id>/role")
    @admin_required
    def change_staff_role(user_id: int) -> Any:
        role = request.form.get("role", "")
        if role not in {"admin", "operator", "viewer"}:
            flash("Selecione um papel válido.", "error")
            return redirect(url_for("admin"))
        database = get_db()
        user = database.execute(
            "SELECT role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None:
            abort(404)
        if user["role"] == "admin" and role != "admin":
            admin_count = database.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin'"
            ).fetchone()[0]
            if admin_count <= 1:
                flash("Não é possível remover o último administrador.", "error")
                return redirect(url_for("admin"))
        database.execute(
            "UPDATE users SET role = ? WHERE id = ?", (role, user_id)
        )
        database.commit()
        record_audit(g.user["id"], "change_role", f"{user_id} · {role}")
        flash("Papel atualizado.", "success")
        return redirect(url_for("admin"))

    @app.post("/admin/users/<int:user_id>/edit")
    @admin_required
    def edit_staff_user(user_id: int) -> Any:
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        if not 3 <= len(username) <= 64:
            flash("O usuário deve ter entre 3 e 64 caracteres.", "error")
            return redirect(url_for("admin"))
        if role not in {"admin", "operator", "viewer"}:
            flash("Selecione um papel válido.", "error")
            return redirect(url_for("admin"))
        database = get_db()
        user = database.execute(
            "SELECT role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None:
            abort(404)
        if user["role"] == "admin" and role != "admin":
            admin_count = database.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin'"
            ).fetchone()[0]
            if admin_count <= 1:
                flash("Não é possível remover o último administrador.", "error")
                return redirect(url_for("admin"))
        try:
            if password:
                if len(password) < 12:
                    flash("A nova senha deve ter pelo menos 12 caracteres.", "error")
                    return redirect(url_for("admin"))
                database.execute(
                    "UPDATE users SET username = ?, password_hash = ?, role = ? "
                    "WHERE id = ?",
                    (username, generate_password_hash(password), role, user_id),
                )
            else:
                database.execute(
                    "UPDATE users SET username = ?, role = ? WHERE id = ?",
                    (username, role, user_id),
                )
            database.commit()
            record_audit(
                g.user["id"], "edit_staff", f"{user_id} · {username} · {role}"
            )
            flash("Usuário administrativo atualizado.", "success")
        except sqlite3.IntegrityError:
            database.rollback()
            flash("Esse usuário já existe.", "error")
        return redirect(url_for("admin"))

    @app.post("/admin/users/<int:user_id>/delete")
    @admin_required
    def delete_staff_user(user_id: int) -> Any:
        database = get_db()
        user = database.execute(
            "SELECT username, role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None:
            abort(404)
        if user["role"] == "admin":
            admin_count = database.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin'"
            ).fetchone()[0]
            if admin_count <= 1:
                flash("Não é possível excluir o último administrador.", "error")
                return redirect(url_for("admin"))
        if user_id == g.user["id"]:
            flash("Não é possível excluir o usuário conectado.", "error")
            return redirect(url_for("admin"))
        database.execute("DELETE FROM users WHERE id = ?", (user_id,))
        database.commit()
        record_audit(g.user["id"], "delete_staff", user["username"])
        flash("Usuário administrativo excluído.", "success")
        return redirect(url_for("admin"))

    @app.post("/admin/clients/<int:user_id>/edit")
    @admin_or_operator_required
    def edit_client(user_id: int) -> Any:
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not 3 <= len(username) <= 64:
            flash("O usuário deve ter entre 3 e 64 caracteres.", "error")
            return redirect(url_for("admin"))
        database = get_db()
        user = database.execute(
            "SELECT role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None or user["role"] != "client":
            abort(404)
        try:
            if password:
                if len(password) < 12:
                    flash("A nova senha deve ter pelo menos 12 caracteres.", "error")
                    return redirect(url_for("admin"))
                database.execute(
                    "UPDATE users SET username = ?, password_hash = ? WHERE id = ?",
                    (username, generate_password_hash(password), user_id),
                )
            else:
                database.execute(
                    "UPDATE users SET username = ? WHERE id = ?",
                    (username, user_id),
                )
            database.commit()
            record_audit(g.user["id"], "edit_client", f"{user_id} · {username}")
            flash("Cliente atualizado.", "success")
        except sqlite3.IntegrityError:
            database.rollback()
            flash("Esse usuário já existe.", "error")
        return redirect(url_for("admin"))

    @app.post("/admin/clients/<int:user_id>/delete")
    @admin_or_operator_required
    def delete_client(user_id: int) -> Any:
        database = get_db()
        user = database.execute(
            "SELECT username, role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if user is None or user["role"] != "client":
            abort(404)
        host_count = database.execute(
            "SELECT COUNT(*) FROM hosts WHERE user_id = ?", (user_id,)
        ).fetchone()[0]
        database.execute("DELETE FROM users WHERE id = ?", (user_id,))
        database.commit()
        record_audit(
            g.user["id"],
            "delete_client",
            f"{user['username']} · {host_count} equipamento(s)",
        )
        flash("Cliente e equipamentos associados excluídos.", "success")
        return redirect(url_for("admin"))

    @app.post("/admin/hosts")
    @admin_or_operator_required
    def create_host() -> Any:
        name = request.form.get("name", "").strip()
        address = request.form.get("address", "").strip()
        device_type = request.form.get("device_type", "")
        color_text = request.form.get("color_text", "").strip().lower()
        color = (
            color_text
            or request.form.get("color", "#6ee7b7").strip().lower()
        )
        client_id = request.form.get("client_id", "")
        client = get_db().execute(
            "SELECT id FROM users WHERE id = ? AND role = 'client'", (client_id,)
        ).fetchone()
        if not 1 <= len(name) <= 80:
            flash("O nome do equipamento deve ter entre 1 e 80 caracteres.", "error")
        elif device_type == "internet" and address not in PUBLIC_INTERNET_TARGETS:
            flash(
                "Para monitorar a Internet, use 8.8.8.8 ou 1.1.1.1.",
                "error",
            )
        elif address in PUBLIC_INTERNET_TARGETS and device_type != "internet":
            flash("Selecione o tipo Internet para esse destino público.", "error")
        elif not valid_private_ip(address) and address not in PUBLIC_INTERNET_TARGETS:
            flash("Informe um endereço IPv4 ou IPv6 privado autorizado.", "error")
        elif not valid_hex_color(color):
            flash("Selecione uma cor hexadecimal válida.", "error")
        elif device_type not in DEVICE_TYPES:
            flash("Selecione um tipo de equipamento válido.", "error")
        elif client is None:
            flash("Selecione um cliente válido.", "error")
        else:
            get_db().execute(
                "INSERT INTO hosts (name, address, device_type, color, user_id) "
                "VALUES (?, ?, ?, ?, ?)",
                (name, address, device_type, color, client["id"]),
            )
            get_db().commit()
            record_audit(g.user["id"], "create_host", f"{name} · {address}")
            flash("Equipamento cadastrado.", "success")
        return redirect(url_for("admin"))

    @app.post("/admin/hosts/<int:host_id>/edit")
    @admin_or_operator_required
    def edit_host(host_id: int) -> Any:
        name = request.form.get("name", "").strip()
        address = request.form.get("address", "").strip()
        device_type = request.form.get("device_type", "")
        color_text = request.form.get("color_text", "").strip().lower()
        color = (
            color_text
            or request.form.get("color", "#6ee7b7").strip().lower()
        )
        client_id = request.form.get("client_id", "")
        database = get_db()
        host = database.execute(
            "SELECT id FROM hosts WHERE id = ?", (host_id,)
        ).fetchone()
        client = database.execute(
            "SELECT id FROM users WHERE id = ? AND role = 'client'", (client_id,)
        ).fetchone()
        if host is None:
            abort(404)
        if not 1 <= len(name) <= 80:
            flash("O nome do equipamento deve ter entre 1 e 80 caracteres.", "error")
        elif device_type == "internet" and address not in PUBLIC_INTERNET_TARGETS:
            flash("Para monitorar a Internet, use 8.8.8.8 ou 1.1.1.1.", "error")
        elif address in PUBLIC_INTERNET_TARGETS and device_type != "internet":
            flash("Selecione o tipo Internet para esse destino público.", "error")
        elif not valid_private_ip(address) and address not in PUBLIC_INTERNET_TARGETS:
            flash("Informe um endereço IPv4 ou IPv6 privado autorizado.", "error")
        elif not valid_hex_color(color):
            flash("Selecione uma cor hexadecimal válida.", "error")
        elif device_type not in DEVICE_TYPES:
            flash("Selecione um tipo de equipamento válido.", "error")
        elif client is None:
            flash("Selecione um cliente válido.", "error")
        else:
            try:
                database.execute(
                    "UPDATE hosts SET name = ?, address = ?, device_type = ?, "
                    "color = ?, user_id = ? WHERE id = ?",
                    (name, address, device_type, color, client["id"], host_id),
                )
                database.commit()
                record_audit(
                    g.user["id"],
                    "edit_host",
                    f"{host_id} · {name} · {address}",
                )
                flash("Equipamento atualizado.", "success")
            except sqlite3.IntegrityError:
                database.rollback()
                flash("Não foi possível atualizar o equipamento.", "error")
        return redirect(url_for("admin"))

    @app.post("/admin/hosts/<int:host_id>/delete")
    @admin_or_operator_required
    def delete_host(host_id: int) -> Any:
        database = get_db()
        host = database.execute(
            "SELECT name, address FROM hosts WHERE id = ?", (host_id,)
        ).fetchone()
        if host is None:
            abort(404)
        database.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
        database.commit()
        record_audit(
            g.user["id"],
            "delete_host",
            f"{host['name']} · {host['address']}",
        )
        flash("Equipamento excluído.", "success")
        return redirect(url_for("admin"))

    @app.post("/admin/discover")
    @admin_or_operator_required
    def discover_hosts() -> Any:
        cidr = request.form.get("network", "").strip()
        confirm = request.form.get("confirm") == "1"
        if not confirm:
            flash("Confirme que você tem autorização para sondar a sub-rede.", "error")
            return redirect(url_for("admin"))
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            flash("Informe uma sub-rede CIDR válida.", "error")
            return redirect(url_for("admin"))
        if (
            not cidr
            or "/" not in cidr
            or not network.is_private
            or network.is_loopback
            or network.is_link_local
            or network.is_multicast
            or network.is_unspecified
            or network.is_reserved
            or network.num_addresses > 256
        ):
            flash("Use uma sub-rede privada com no máximo 256 endereços.", "error")
            return redirect(url_for("admin"))
        client_id = request.form.get("client_id", "")
        client = get_db().execute(
            "SELECT id FROM users WHERE id = ? AND role = 'client'", (client_id,)
        ).fetchone()
        if client is None:
            flash("Selecione um cliente válido.", "error")
            return redirect(url_for("admin"))
        default_type = request.form.get("default_device_type", "")
        if default_type not in DEVICE_TYPES or default_type == "internet":
            flash("Selecione um tipo padrão válido.", "error")
            return redirect(url_for("admin"))
        database = get_db()
        existing = {
            row["address"]
            for row in database.execute("SELECT address FROM hosts")
        }
        discovered = []
        for address in network.hosts():
            normalized = str(address)
            if (
                normalized in existing
                or not valid_private_ip(normalized)
            ):
                continue
            online, _ping_ms, _ping_error = ping_host(normalized)
            if online:
                discovered.append(
                    (normalized, normalized, default_type, client["id"])
                )
        if discovered:
            database.executemany(
                "INSERT INTO hosts (name, address, device_type, user_id) "
                "VALUES (?, ?, ?, ?)",
                discovered,
            )
            database.commit()
            record_audit(
                g.user["id"],
                "discover",
                f"{cidr} · {len(discovered)} encontrado(s)",
            )
        flash(
            f"{len(discovered)} equipamento(s) encontrado(s) na faixa autorizada.",
            "success" if discovered else "error",
        )
        return redirect(url_for("admin"))

    @app.post("/admin/map/links")
    @admin_or_operator_required
    def create_map_link() -> Any:
        try:
            source_id = int(request.form.get("source_id", ""))
            target_id = int(request.form.get("target_id", ""))
        except ValueError:
            flash("Selecione dois equipamentos válidos.", "error")
            return redirect(url_for("admin"))
        if source_id == target_id:
            flash("Uma ligação precisa conectar dois equipamentos diferentes.", "error")
            return redirect(url_for("admin"))

        database = get_db()
        existing_hosts = database.execute(
            "SELECT id FROM hosts WHERE id IN (?, ?)", (source_id, target_id)
        ).fetchall()
        if len(existing_hosts) != 2:
            flash("Um dos equipamentos selecionados não existe.", "error")
            return redirect(url_for("admin"))

        source_id, target_id = sorted((source_id, target_id))
        try:
            database.execute(
                "INSERT INTO host_links (source_host_id, target_host_id) "
                "VALUES (?, ?)",
                (source_id, target_id),
            )
            database.commit()
            record_audit(g.user["id"], "create_map_link", f"{source_id} → {target_id}")
            flash("Ligação adicionada ao mapa.", "success")
        except sqlite3.IntegrityError:
            database.rollback()
            flash("Esses equipamentos já estão ligados no mapa.", "error")
        return redirect(url_for("admin"))

    @app.post("/admin/map/links/<int:link_id>/delete")
    @admin_or_operator_required
    def delete_map_link(link_id: int) -> Any:
        database = get_db()
        cursor = database.execute("DELETE FROM host_links WHERE id = ?", (link_id,))
        if cursor.rowcount == 0:
            flash("Ligação não encontrada.", "error")
        else:
            database.commit()
            record_audit(g.user["id"], "delete_map_link", str(link_id))
            flash("Ligação removida do mapa.", "success")
        return redirect(url_for("admin"))

    @app.post("/admin/map/position")
    @admin_or_operator_required
    def update_map_position() -> Any:
        try:
            host_id = int(request.form.get("host_id", ""))
            x = float(request.form.get("x", ""))
            y = float(request.form.get("y", ""))
        except ValueError:
            return jsonify(error="Posição inválida."), 400
        if (
            not math.isfinite(x)
            or not math.isfinite(y)
            or not 0 <= x <= 1000
            or not 0 <= y <= 10000
        ):
            return jsonify(error="Posição fora dos limites do mapa."), 400

        database = get_db()
        cursor = database.execute(
            "UPDATE hosts SET map_x = ?, map_y = ? WHERE id = ?",
            (x, y, host_id),
        )
        if cursor.rowcount == 0:
            database.rollback()
            return jsonify(error="Equipamento não encontrado."), 404
        database.commit()
        record_audit(g.user["id"], "map_position", f"{host_id} · {x},{y}")
        return jsonify(success=True)

    return app


if __name__ == "__main__":
    os.environ["NETMON_SCHEDULER"] = "1"
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=False)


def run_monitor_cycle_job() -> None:
    os.environ["NETMON_SCHEDULER"] = "0"
    worker_app = create_app()
    worker_app.extensions["monitor_run_once"]()
