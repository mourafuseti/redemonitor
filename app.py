import functools
import ipaddress
import math
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import threading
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
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


MONITORED_PORTS = {
    22: "SSH",
    53: "DNS TCP",
    80: "HTTP",
    443: "HTTPS",
    3389: "RDP",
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
    "server": {"label": "Servidor", "icon": "🗄️"},
    "computer": {"label": "Computador", "icon": "🖥️"},
    "printer": {"label": "Impressora", "icon": "🖨️"},
    "camera": {"label": "Câmera", "icon": "📷"},
    "internet": {"label": "Internet", "icon": "🌐"},
}

F = TypeVar("F", bound=Callable[..., Any])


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
    ports = []
    for port, service in MONITORED_PORTS.items():
        try:
            with socket.create_connection((address, port), timeout=0.4):
                is_open = True
        except OSError:
            is_open = False
        ports.append({"number": port, "service": service, "is_open": is_open})
    return {
        "online": online,
        "ping_ms": ping_ms,
        "ping_error": ping_error,
        "ports": ports,
    }


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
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
            CREATE TABLE IF NOT EXISTS host_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                target_host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
                CHECK (source_host_id < target_host_id),
                UNIQUE (source_host_id, target_host_id)
            );
            """
        )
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
            except Exception:
                app.logger.exception(
                    "Falha ao monitorar o equipamento %s.", host["id"]
                )
        database.commit()

    app.extensions["monitor_run_once"] = run_monitor_cycle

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

        return {"csrf_token": csrf_token}

    def login_required(view: F) -> F:
        @functools.wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if g.get("user") is None:
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped  # type: ignore[return-value]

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
            int(os.environ.get("NETMON_MONITOR_INTERVAL_SECONDS", "60")),
        )
    except ValueError:
        app.logger.warning(
            "NETMON_MONITOR_INTERVAL_SECONDS inválido; usando 60 segundos."
        )

    scheduler_enabled = (
        os.environ.get("NETMON_SCHEDULER") == "1"
        and not app.config.get("TESTING")
    )
    if scheduler_enabled:
        stop_event = threading.Event()

        def monitor_loop() -> None:
            with app.app_context():
                while True:
                    try:
                        run_monitor_cycle()
                    except Exception:
                        app.logger.exception(
                            "Falha geral no ciclo automático de monitoramento."
                        )
                    if stop_event.wait(monitor_interval):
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
        if g.user["role"] == "admin":
            return redirect(url_for("admin"))
        return redirect(url_for("dashboard"))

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
                session.clear()
                session["user_id"] = user["id"]
                return redirect(url_for("index"))
        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout() -> Any:
        session.clear()
        return redirect(url_for("login"))

    @app.get("/dashboard")
    @login_required
    def dashboard() -> Any:
        if g.user["role"] != "client":
            return redirect(url_for("admin"))
        hosts = get_db().execute(
            "SELECT id, name, address, device_type FROM hosts "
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
            monitored_hosts.append(
                {
                    "id": host["id"],
                    "name": host["name"],
                    "address": host["address"],
                    "device_icon": DEVICE_TYPES[host["device_type"]]["icon"],
                    "device_image": DEVICE_TYPES[host["device_type"]].get("image"),
                    "device_label": DEVICE_TYPES[host["device_type"]]["label"],
                    **result,
                }
            )
        database.commit()
        return render_template("dashboard.html", hosts=monitored_hosts)

    @app.get("/mapa")
    @login_required
    def network_map_page() -> Any:
        database = get_db()
        if g.user["role"] == "admin":
            hosts = database.execute(
                """
                SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                       hosts.map_x, hosts.map_y, users.username
                FROM hosts JOIN users ON users.id = hosts.user_id
                ORDER BY users.username, hosts.name
                """
            ).fetchall()
        else:
            hosts = database.execute(
                """
                SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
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
        if g.user["role"] != "admin" and host["user_id"] != g.user["id"]:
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
        )

    @app.get("/admin")
    @admin_required
    def admin() -> Any:
        database = get_db()
        clients = database.execute(
            "SELECT id, username FROM users WHERE role = 'client' ORDER BY username"
        ).fetchall()
        hosts = database.execute(
            """
            SELECT hosts.id, hosts.name, hosts.address, hosts.device_type,
                   hosts.map_x, hosts.map_y, users.username
            FROM hosts JOIN users ON users.id = hosts.user_id
            ORDER BY users.username, hosts.name
            """
        ).fetchall()
        map_nodes, map_links, map_height, online_count = build_map_view(hosts)
        return render_template(
            "admin.html",
            clients=clients,
            hosts=hosts,
            device_types=DEVICE_TYPES,
            map_nodes=map_nodes,
            map_links=map_links,
            map_height=map_height,
            online_count=online_count,
            scheduler_enabled=scheduler_enabled,
            scheduler_interval=monitor_interval,
            editable=True,
        )

    @app.post("/admin/clients")
    @admin_required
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
                flash("Cliente criado.", "success")
            except sqlite3.IntegrityError:
                get_db().rollback()
                flash("Esse usuário já existe.", "error")
        return redirect(url_for("admin"))

    @app.post("/admin/hosts")
    @admin_required
    def create_host() -> Any:
        name = request.form.get("name", "").strip()
        address = request.form.get("address", "").strip()
        device_type = request.form.get("device_type", "")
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
        elif device_type not in DEVICE_TYPES:
            flash("Selecione um tipo de equipamento válido.", "error")
        elif client is None:
            flash("Selecione um cliente válido.", "error")
        else:
            get_db().execute(
                "INSERT INTO hosts (name, address, device_type, user_id) "
                "VALUES (?, ?, ?, ?)",
                (name, address, device_type, client["id"]),
            )
            get_db().commit()
            flash("Equipamento cadastrado.", "success")
        return redirect(url_for("admin"))

    @app.post("/admin/map/links")
    @admin_required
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
            flash("Ligação adicionada ao mapa.", "success")
        except sqlite3.IntegrityError:
            database.rollback()
            flash("Esses equipamentos já estão ligados no mapa.", "error")
        return redirect(url_for("admin"))

    @app.post("/admin/map/links/<int:link_id>/delete")
    @admin_required
    def delete_map_link(link_id: int) -> Any:
        database = get_db()
        cursor = database.execute("DELETE FROM host_links WHERE id = ?", (link_id,))
        if cursor.rowcount == 0:
            flash("Ligação não encontrada.", "error")
        else:
            database.commit()
            flash("Ligação removida do mapa.", "success")
        return redirect(url_for("admin"))

    @app.post("/admin/map/position")
    @admin_required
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
        return jsonify(success=True)

    return app


if __name__ == "__main__":
    os.environ["NETMON_SCHEDULER"] = "1"
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=False)
