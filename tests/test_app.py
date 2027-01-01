import base64
import hashlib
import hmac
import io
import re
import sqlite3
import tempfile
import time
import unittest
from contextlib import nullcontext
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

import app as monitor


class MonitorAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        database = Path(self.temp_dir.name) / "test.sqlite"
        self.application = monitor.create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key",
                "DATABASE": str(database),
                "BOOTSTRAP_ADMIN_USERNAME": "admin",
                "BOOTSTRAP_ADMIN_PASSWORD": "secure-test-password",
            }
        )
        self.client = self.application.test_client()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def token(self) -> str:
        page = self.client.get("/login")
        match = re.search(
            r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)
        )
        self.assertIsNotNone(match)
        return match.group(1)

    def query(self, statement: str, parameters: tuple = ()) -> tuple:
        database = sqlite3.connect(self.application.config["DATABASE"])
        try:
            row = database.execute(statement, parameters).fetchone()
            return tuple(row)
        finally:
            database.close()

    def totp_code(self, secret: str) -> str:
        padding = "=" * (-len(secret) % 8)
        key = base64.b32decode(secret + padding, casefold=True)
        counter = int(time.time()) // 30
        digest = hmac.new(
            key,
            counter.to_bytes(8, "big"),
            hashlib.sha1,
        ).digest()
        index = digest[-1] & 0x0F
        value = int.from_bytes(digest[index:index + 4], "big") & 0x7FFFFFFF
        return f"{value % 1_000_000:06d}"

    def login(self, username: str, password: str) -> None:
        response = self.client.post(
            "/login",
            data={
                "csrf_token": self.token(),
                "username": username,
                "password": password,
            },
        )
        self.assertEqual(response.status_code, 302)

    def test_admin_creates_client_and_private_host(self) -> None:
        self.login("admin", "secure-test-password")
        response = self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        self.assertEqual(response.status_code, 302)

        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]

        response = self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Roteador",
                "address": "192.168.1.1",
                "device_type": "router",
                "client_id": str(client_id),
            },
        )
        self.assertEqual(response.status_code, 302)
        self.login("cliente1", "client-test-password")
        with patch.object(
            monitor,
            "check_host",
            return_value={
                "online": True,
                "ping_ms": "3 ms",
                "ping_error": None,
                "ports": [],
            },
        ):
            dashboard = self.client.get("/dashboard")
        self.assertIn("Roteador", dashboard.get_data(as_text=True))
        self.assertIn("192.168.1.1", dashboard.get_data(as_text=True))
        self.assertIn("3 ms", dashboard.get_data(as_text=True))
        self.assertIn("images/router.svg", dashboard.get_data(as_text=True))

    def test_mikrotik_device_type_can_be_created(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        response = self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "MikroTik principal",
                "address": "192.168.10.1",
                "device_type": "mikrotik",
                "client_id": str(client_id),
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query(
                "SELECT device_type FROM hosts WHERE name = ?",
                ("MikroTik principal",),
            )[0],
            "mikrotik",
        )

    def test_noc_page_renders_host_with_map_position_columns(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "MikroTik",
                "address": "192.168.10.1",
                "device_type": "mikrotik",
                "client_id": str(client_id),
            },
        )
        with patch.object(
            monitor,
            "ping_host",
            return_value=(True, "1 ms", None),
        ):
            response = self.client.get("/noc")
        self.assertEqual(response.status_code, 200)
        self.assertIn("MikroTik", response.get_data(as_text=True))
        self.assertIn('href="/admin/map"', response.get_data(as_text=True))
        self.assertIn(">Voltar</a>", response.get_data(as_text=True))

    def test_noc_page_shows_open_ports_and_last_check(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "MikroTik",
                "address": "192.168.10.1",
                "device_type": "mikrotik",
                "client_id": str(client_id),
            },
        )
        host_id = self.query("SELECT id FROM hosts")[0]
        database = sqlite3.connect(self.application.config["DATABASE"])
        try:
            database.execute(
                "INSERT INTO host_alert_states "
                "(host_id, last_online, last_open_ports, updated_at) "
                "VALUES (?, ?, ?, ?)",
                (host_id, 1, "[80,443,8291]", "2027-01-01 10:00:00"),
            )
            database.commit()
        finally:
            database.close()
        with patch.object(
            monitor,
            "ping_host",
            return_value=(True, "1 ms", None),
        ):
            response = self.client.get("/noc")
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Portas: 80, 443, 8291", page)
        self.assertIn('data-host-open-ports="80,443,8291"', page)
        self.assertIn("2027-01-01 10:00:00", page)

    def test_noc_floorplan_upload_accepts_multipart_csrf(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.get("/noc")
        response = self.client.post(
            "/noc/floorplan",
            data={
                "csrf_token": self.token(),
                "floorplan": (io.BytesIO(b"fake-png"), "planta.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query("SELECT COUNT(*) FROM noc_floorplans")[0],
            1,
        )

    def test_noc_floorplan_uses_cover_fit(self) -> None:
        self.login("admin", "secure-test-password")
        database = sqlite3.connect(self.application.config["DATABASE"])
        try:
            database.execute(
                "INSERT INTO noc_floorplans (filename) VALUES (?)",
                ("planta.png",),
            )
            database.commit()
        finally:
            database.close()
        response = self.client.get("/noc")
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('class="noc-viewport has-floorplan"', page)
        self.assertIn('id="noc-floorplan-image"', page)
        self.assertIn('id="noc-floorplan-out"', page)
        self.assertIn('id="noc-floorplan-in"', page)
        self.assertIn('id="noc-floorplan-fit"', page)
        self.assertIn("1920×1080 px", page)
        self.assertIn("proporção 16:9", page)
        self.assertIn('class="noc-legend"', page)
        self.assertIn('id="noc-detail"', page)

    def test_sensors_page_uses_admin_sidebar_layout(self) -> None:
        self.login("admin", "secure-test-password")
        response = self.client.get("/admin/sensors")
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('class="admin-layout"', page)
        self.assertIn('class="dashboard-menu"', page)
        self.assertIn('menu-active', page)
        self.assertNotIn('sensor-menu', page)

    def test_overview_dashboard_uses_dense_kpis_and_sidebar(self) -> None:
        self.login("admin", "secure-test-password")
        response = self.client.get("/overview")
        page = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('class="overview-kpi-grid"', page)
        self.assertIn('class="dashboard-menu"', page)
        self.assertIn("Visão geral", page)
        self.assertIn("Equipamentos críticos", page)
        self.assertIn("Todos os sensores", page)

    def test_mikrotik_snmp_preset_creates_oid(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "MikroTik",
                "address": "192.168.10.1",
                "device_type": "mikrotik",
                "client_id": str(client_id),
            },
        )
        host_id = self.query("SELECT id FROM hosts")[0]
        response = self.client.post(
            "/admin/sensors",
            data={
                "csrf_token": self.token(),
                "host_id": str(host_id),
                "protocol": "snmp_v2c",
                "preset": "uptime",
                "metric": "",
                "oid_or_command": "",
                "warning_value": "",
                "critical_value": "",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query(
                "SELECT oid_or_command FROM sensors WHERE host_id = ?",
                (host_id,),
            )[0],
            "1.3.6.1.2.1.1.3.0",
        )

    def test_snmp_v2c_sensor_awaits_pysnmp_coroutine(self) -> None:
        async def fake_get_cmd(*_args: object, **_kwargs: object) -> tuple:
            return (None, 0, 0, [(None, 42)])

        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "MikroTik",
                "address": "192.168.10.1",
                "device_type": "mikrotik",
                "client_id": str(client_id),
            },
        )
        host_id = self.query("SELECT id FROM hosts")[0]
        self.client.post(
            "/admin/sensors",
            data={
                "csrf_token": self.token(),
                "host_id": str(host_id),
                "protocol": "snmp_v2c",
                "preset": "uptime",
                "metric": "",
                "oid_or_command": "",
                "warning_value": "",
                "critical_value": "",
            },
        )
        with patch.object(monitor, "get_cmd", new=fake_get_cmd):
            with self.application.app_context():
                self.application.extensions["run_sensor_cycle"]()
        status, value = self.query(
            "SELECT status, value FROM sensors WHERE host_id = ?", (host_id,)
        )
        self.assertEqual(status, "up")
        self.assertEqual(value, 42.0)

    def test_sensor_history_records_value_and_renders_chart(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "MikroTik",
                "address": "192.168.10.1",
                "device_type": "mikrotik",
                "client_id": str(client_id),
            },
        )
        host_id = self.query("SELECT id FROM hosts")[0]
        self.client.post(
            "/admin/sensors",
            data={
                "csrf_token": self.token(),
                "host_id": str(host_id),
                "protocol": "snmp_v2c",
                "preset": "uptime",
                "metric": "",
                "oid_or_command": "",
                "warning_value": "",
                "critical_value": "",
            },
        )
        sensor_id = self.query("SELECT id FROM sensors")[0]
        database = sqlite3.connect(self.application.config["DATABASE"])
        try:
            database.execute(
                "INSERT INTO sensor_measurements (sensor_id, value, status) "
                "VALUES (?, ?, ?)",
                (sensor_id, 42.0, "up"),
            )
            database.commit()
        finally:
            database.close()
        response = self.client.get(f"/sensor/history/{sensor_id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn("sensor-value-chart", response.get_data(as_text=True))
        self.assertIn("42.0", response.get_data(as_text=True))

    def test_routeros_command_preset_creates_command(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "MikroTik",
                "address": "192.168.10.1",
                "device_type": "mikrotik",
                "client_id": str(client_id),
            },
        )
        host_id = self.query("SELECT id FROM hosts")[0]
        response = self.client.post(
            "/admin/sensors",
            data={
                "csrf_token": self.token(),
                "host_id": str(host_id),
                "protocol": "routeros_api",
                "preset": "routeros_api_interface_traffic",
                "metric": "",
                "oid_or_command": "",
                "interface_name": "ether2",
                "warning_value": "",
                "critical_value": "",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query(
                "SELECT oid_or_command FROM sensors WHERE host_id = ?",
                (host_id,),
            )[0],
            "/interface/monitor-traffic interface=ether2 once",
        )

    def test_mikrotik_complete_template_creates_sensors(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "MikroTik",
                "address": "192.168.10.1",
                "device_type": "mikrotik",
                "client_id": str(client_id),
            },
        )
        host_id = self.query("SELECT id FROM hosts")[0]
        response = self.client.post(
            "/admin/sensors/mikrotik-template",
            data={
                "csrf_token": self.token(),
                "host_id": str(host_id),
                "interface_index": "1",
                "interface_name": "ether1",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query(
                "SELECT COUNT(*) FROM sensors WHERE host_id = ?", (host_id,)
            )[0],
            15,
        )

    def test_ping_host_extracts_numeric_and_sub_millisecond_latency(self) -> None:
        for output, expected in (
            ("Resposta de 192.168.1.1: tempo=12ms TTL=64", "12 ms"),
            ("Reply from 192.168.1.1: time<1ms TTL=64", "< 1 ms"),
        ):
            with self.subTest(expected=expected):
                result = CompletedProcess(["ping"], 0, stdout=output)
                with patch.object(monitor.subprocess, "run", return_value=result):
                    self.assertEqual(
                        monitor.ping_host("192.168.1.1"),
                        (True, expected, None),
                    )

    def test_background_monitor_cycle_records_measurement(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Servidor",
                "address": "192.168.10.2",
                "device_type": "server",
                "client_id": str(client_id),
            },
        )
        with patch.object(
            monitor,
            "check_host",
            return_value={
                "online": True,
                "ping_ms": "7 ms",
                "ping_error": None,
                "ports": [
                    {"number": 22, "service": "SSH", "is_open": True},
                    {"number": 80, "service": "HTTP", "is_open": False},
                ],
            },
        ):
            with self.application.app_context():
                self.application.extensions["monitor_run_once"]()
        self.assertEqual(
            self.query(
                "SELECT online, ping_ms, open_ports FROM measurements"
            ),
            (1, 7.0, 1),
        )

    def test_alert_state_sends_telegram_and_email_on_transition(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Servidor",
                "address": "192.168.10.2",
                "device_type": "server",
                "client_id": str(client_id),
            },
        )
        online = {
            "online": True,
            "ping_ms": "7 ms",
            "ping_error": None,
            "ports": [
                {"number": 22, "service": "SSH", "is_open": True},
                {"number": 80, "service": "HTTP", "is_open": False},
            ],
        }
        offline = {
            "online": False,
            "ping_ms": None,
            "ping_error": None,
            "ports": [
                {"number": 22, "service": "SSH", "is_open": False},
                {"number": 80, "service": "HTTP", "is_open": False},
            ],
        }
        environment = {
            "NETMON_TELEGRAM_BOT_TOKEN": "test-token",
            "NETMON_TELEGRAM_CHAT_ID": "test-chat",
            "NETMON_SMTP_HOST": "smtp.test",
            "NETMON_SMTP_PORT": "587",
            "NETMON_SMTP_FROM": "monitor@test.local",
            "NETMON_SMTP_TO": "admin@test.local",
            "NETMON_SMTP_TLS": "0",
        }
        with patch.dict(monitor.os.environ, environment):
            with patch.object(
                monitor,
                "check_host",
                side_effect=(online, offline),
            ):
                with patch.object(monitor.urllib.request, "urlopen") as telegram:
                    telegram.return_value.__enter__.return_value.read.return_value = (
                        b'{"ok":true}'
                    )
                    with patch.object(monitor.smtplib, "SMTP") as smtp:
                        with self.application.app_context():
                            self.application.extensions["monitor_run_once"]()
                            self.application.extensions["monitor_run_once"]()
        telegram.assert_called_once()
        smtp.assert_called_once_with("smtp.test", 587, timeout=8)
        smtp.return_value.__enter__.return_value.send_message.assert_called_once()
        self.assertEqual(
            self.query("SELECT last_online FROM host_alert_states")[0], 0
        )

    def test_mapa_is_view_only_and_clients_see_only_their_hosts(self) -> None:
        self.login("admin", "secure-test-password")
        for username in ("cliente1", "cliente2"):
            self.client.post(
                "/admin/clients",
                data={
                    "csrf_token": self.token(),
                    "username": username,
                    "password": "client-test-password",
                },
            )
        client1_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        client2_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente2",)
        )[0]
        for name, address, client_id in (
            ("Servidor 1", "192.168.10.2", client1_id),
            ("Servidor 2", "192.168.10.3", client2_id),
        ):
            self.client.post(
                "/admin/hosts",
                data={
                    "csrf_token": self.token(),
                    "name": name,
                    "address": address,
                    "device_type": "server",
                    "client_id": str(client_id),
                },
            )
        self.login("cliente1", "client-test-password")
        with patch.object(monitor, "ping_host", return_value=(True, "5 ms", None)):
            page = self.client.get("/mapa").get_data(as_text=True)
        self.assertIn("Servidor 1", page)
        self.assertNotIn("Servidor 2", page)

        self.assertNotIn("Adicionar ligação", page)
        self.assertNotIn("Remover", page)
        self.assertNotIn("map.js", page)

    def test_map_online_status_has_dark_text_on_green_badge(self) -> None:
        style = Path("static/style.css").read_text(encoding="utf-8")
        self.assertIn(".map-node-state.status-up", style)
        self.assertIn("background: #6ee7b7", style)
        self.assertIn("color: #08251d", style)

    def test_health_dashboard_uses_authorized_hosts_and_measurements(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Servidor",
                "address": "192.168.10.2",
                "device_type": "server",
                "client_id": str(client_id),
            },
        )
        host_id = self.query("SELECT id FROM hosts")[0]
        database = sqlite3.connect(self.application.config["DATABASE"])
        database.executemany(
            "INSERT INTO measurements "
            "(host_id, online, ping_ms, open_ports) VALUES (?, ?, ?, ?)",
            (
                (host_id, 1, 10.0, 1),
                (host_id, 0, None, 0),
                (host_id, 1, 20.0, 1),
            ),
        )
        database.commit()
        database.close()
        self.login("cliente1", "client-test-password")
        page = self.client.get("/health").get_data(as_text=True)
        self.assertIn("Saúde da rede", page)
        self.assertIn("66.7%", page)
        self.assertIn("15.0 ms", page)
        self.assertIn("Servidor", page)

    def test_port_history_records_each_monitored_port(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Servidor",
                "address": "192.168.10.2",
                "device_type": "server",
                "client_id": str(client_id),
            },
        )
        result = {
            "online": True,
            "ping_ms": "7 ms",
            "ping_error": None,
            "ports": [
                {"number": 22, "service": "SSH", "is_open": True},
                {"number": 80, "service": "HTTP", "is_open": False},
            ],
        }
        with patch.object(monitor, "check_host", return_value=result):
            self.login("cliente1", "client-test-password")
            self.client.get("/dashboard")
        self.assertEqual(
            self.query("SELECT COUNT(*) FROM port_measurements")[0], 2
        )
        host_id = self.query("SELECT id FROM hosts")[0]
        history = self.client.get(f"/history/{host_id}").get_data(as_text=True)
        self.assertIn("Histórico por porta", history)
        self.assertIn(":22", history)
        self.assertIn(":80", history)

    def test_safe_discovery_scans_only_confirmed_private_cidr(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        with patch.object(
            monitor,
            "ping_host",
            side_effect=((True, "2 ms", None), (False, None, None)),
        ) as ping:
            response = self.client.post(
                "/admin/discover",
                data={
                    "csrf_token": self.token(),
                    "network": "192.168.10.0/30",
                    "client_id": str(client_id),
                    "default_device_type": "computer",
                    "confirm": "1",
                },
            )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(ping.call_count, 2)
        self.assertEqual(
            self.query("SELECT address FROM hosts")[0], "192.168.10.1"
        )

    def test_two_factor_login_and_setup_qr(self) -> None:
        secret = "JBSWY3DPEHPK3PXP"
        database = sqlite3.connect(self.application.config["DATABASE"])
        database.execute(
            "UPDATE users SET totp_secret = ?, totp_enabled = 1 "
            "WHERE username = 'admin'",
            (secret,),
        )
        database.commit()
        database.close()
        response = self.client.post(
            "/login",
            data={
                "csrf_token": self.token(),
                "username": "admin",
                "password": "secure-test-password",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/2fa")
        response = self.client.post(
            "/2fa",
            data={
                "csrf_token": self.token(),
                "code": self.totp_code(secret),
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/")
        database = sqlite3.connect(self.application.config["DATABASE"])
        database.execute(
            "UPDATE users SET totp_enabled = 0 WHERE username = 'admin'"
        )
        database.commit()
        database.close()
        setup = self.client.get("/2fa/setup")
        self.assertEqual(setup.status_code, 200)
        self.assertIn("data:image/png;base64,", setup.get_data(as_text=True))

    def test_password_reset_uses_one_time_token(self) -> None:
        environment = {
            "NETMON_SMTP_HOST": "smtp.test",
            "NETMON_SMTP_PORT": "587",
            "NETMON_SMTP_FROM": "monitor@test.local",
            "NETMON_SMTP_TO": "admin@test.local",
            "NETMON_SMTP_TLS": "0",
        }
        with patch.dict(monitor.os.environ, environment):
            with patch.object(
                monitor.secrets,
                "token_urlsafe",
                return_value="test-reset-token",
            ):
                with patch.object(monitor.smtplib, "SMTP") as smtp:
                    response = self.client.post(
                        "/forgot",
                        data={
                            "csrf_token": self.token(),
                            "username": "admin",
                        },
                    )
        self.assertEqual(response.status_code, 302)
        smtp.assert_called_once_with("smtp.test", 587, timeout=8)
        smtp.return_value.__enter__.return_value.send_message.assert_called_once()
        response = self.client.get("/reset/test-reset-token")
        self.assertEqual(response.status_code, 200)
        response = self.client.post(
            "/reset/test-reset-token",
            data={
                "csrf_token": self.token(),
                "password": "new-secure-password",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query(
                "SELECT used_at IS NOT NULL FROM password_reset_tokens"
            )[0],
            1,
        )
        self.assertEqual(
            self.client.get("/reset/test-reset-token").status_code,
            400,
        )

    def test_operator_edits_but_viewer_is_read_only(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/users",
            data={
                "csrf_token": self.token(),
                "username": "operador",
                "password": "operator-password",
                "role": "operator",
            },
        )
        self.client.post(
            "/admin/users",
            data={
                "csrf_token": self.token(),
                "username": "visualizador",
                "password": "viewer-password",
                "role": "viewer",
            },
        )
        self.login("operador", "operator-password")
        page = self.client.get("/admin/register").get_data(as_text=True)
        self.assertIn("Novo cliente", page)
        self.assertNotIn("Usuários administrativos", page)
        self.login("visualizador", "viewer-password")
        page = self.client.get("/admin/map").get_data(as_text=True)
        self.assertNotIn("Novo cliente", page)
        self.assertIn("Mapa da rede", page)

    def test_login_is_recorded_in_audit_log(self) -> None:
        self.login("admin", "secure-test-password")
        self.assertEqual(
            self.query(
                "SELECT action FROM audit_logs ORDER BY id DESC"
            )[0],
            "login",
        )

    def test_last_admin_cannot_be_demoted(self) -> None:
        self.login("admin", "secure-test-password")
        admin_id = self.query(
            "SELECT id FROM users WHERE username = 'admin'"
        )[0]
        response = self.client.post(
            f"/admin/users/{admin_id}/role",
            data={
                "csrf_token": self.token(),
                "role": "viewer",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query("SELECT role FROM users WHERE id = ?", (admin_id,))[0],
            "admin",
        )

    def test_admin_can_edit_and_delete_client_cascade(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Servidor",
                "address": "192.168.10.2",
                "device_type": "server",
                "client_id": str(client_id),
            },
        )
        response = self.client.post(
            f"/admin/clients/{client_id}/edit",
            data={
                "csrf_token": self.token(),
                "username": "cliente_editado",
                "password": "",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query("SELECT username FROM users WHERE id = ?", (client_id,))[0],
            "cliente_editado",
        )
        response = self.client.post(
            f"/admin/clients/{client_id}/delete",
            data={"csrf_token": self.token()},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query("SELECT COUNT(*) FROM users WHERE id = ?", (client_id,))[0],
            0,
        )
        self.assertEqual(
            self.query("SELECT COUNT(*) FROM hosts WHERE user_id = ?", (client_id,))[0],
            0,
        )

    def test_admin_can_edit_and_delete_host(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Servidor",
                "address": "192.168.10.2",
                "device_type": "server",
                "client_id": str(client_id),
            },
        )
        host_id = self.query("SELECT id FROM hosts")[0]
        response = self.client.post(
            f"/admin/hosts/{host_id}/edit",
            data={
                "csrf_token": self.token(),
                "name": "Servidor editado",
                "address": "192.168.10.3",
                "device_type": "computer",
                "color": "#ff0000",
                "client_id": str(client_id),
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query(
                "SELECT name, address, device_type FROM hosts WHERE id = ?",
                (host_id,),
            ),
            ("Servidor editado", "192.168.10.3", "computer"),
        )
        self.assertEqual(
            self.query("SELECT color FROM hosts WHERE id = ?", (host_id,))[0],
            "#ff0000",
        )
        response = self.client.post(
            f"/admin/hosts/{host_id}/delete",
            data={"csrf_token": self.token()},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query("SELECT COUNT(*) FROM hosts WHERE id = ?", (host_id,))[0],
            0,
        )

    def test_viewer_cannot_create_host(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/users",
            data={
                "csrf_token": self.token(),
                "username": "visualizador",
                "password": "viewer-password",
                "role": "viewer",
            },
        )
        self.login("visualizador", "viewer-password")
        response = self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Servidor",
                "address": "192.168.10.2",
                "device_type": "server",
                "client_id": "1",
            },
        )
        self.assertEqual(response.status_code, 403)

    def test_client_cannot_read_other_clients_history(self) -> None:
        self.login("admin", "secure-test-password")
        for username in ("cliente1", "cliente2"):
            self.client.post(
                "/admin/clients",
                data={
                    "csrf_token": self.token(),
                    "username": username,
                    "password": "client-test-password",
                },
            )
        client1_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        client2_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente2",)
        )[0]
        for name, address, client_id in (
            ("Servidor 1", "192.168.10.2", client1_id),
            ("Servidor 2", "192.168.10.3", client2_id),
        ):
            self.client.post(
                "/admin/hosts",
                data={
                    "csrf_token": self.token(),
                    "name": name,
                    "address": address,
                    "device_type": "server",
                    "client_id": str(client_id),
                },
            )
        host2_id = self.query(
            "SELECT id FROM hosts WHERE address = ?", ("192.168.10.3",)
        )[0]
        self.login("cliente1", "client-test-password")
        self.assertEqual(
            self.client.get(f"/history/{host2_id}").status_code,
            403,
        )

    def test_invalid_2fa_code_is_rejected(self) -> None:
        secret = "JBSWY3DPEHPK3PXP"
        database = sqlite3.connect(self.application.config["DATABASE"])
        database.execute(
            "UPDATE users SET totp_secret = ?, totp_enabled = 1 "
            "WHERE username = 'admin'",
            (secret,),
        )
        database.commit()
        database.close()
        self.client.post(
            "/login",
            data={
                "csrf_token": self.token(),
                "username": "admin",
                "password": "secure-test-password",
            },
        )
        response = self.client.post(
            "/2fa",
            data={
                "csrf_token": self.token(),
                "code": "000000",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Código 2FA inválido.", response.get_data(as_text=True))

    def test_exports_csv_json_and_pdf(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Servidor",
                "address": "192.168.10.2",
                "device_type": "server",
                "client_id": str(client_id),
            },
        )
        csv_response = self.client.get("/export/csv")
        json_response = self.client.get("/export/json")
        pdf_response = self.client.get("/export/pdf")
        self.assertEqual(csv_response.status_code, 200)
        self.assertIn("Servidor", csv_response.get_data(as_text=True))
        self.assertEqual(json_response.status_code, 200)
        self.assertIn("Servidor", json_response.get_data(as_text=True))
        self.assertEqual(pdf_response.status_code, 200)
        self.assertEqual(pdf_response.data[:4], b"%PDF")

    def test_queue_enqueue_extension_exists(self) -> None:
        self.assertIn("monitor_enqueue", self.application.extensions)

    def test_health_check_returns_ok(self) -> None:
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ok"})

    def test_screenshot_static_file_requires_admin_login(self) -> None:
        response = self.client.get("/static/screenshots/login.png")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.location)
        asset = self.client.get("/static/style.css")
        self.assertEqual(asset.status_code, 200)

    def test_screenshot_capturer_includes_noc_page(self) -> None:
        script = Path("capture_screenshots.py").read_text(encoding="utf-8")
        self.assertIn('capture(page, "noc", f"{BASE_URL}/noc")', script)

    def test_remote_redis_without_tls_is_rejected(self) -> None:
        environment = {
            "NETMON_QUEUE": "1",
            "NETMON_REDIS_URL": "redis://redis.example.com:6379/0",
        }
        with patch.dict(monitor.os.environ, environment):
            with self.assertRaisesRegex(
                RuntimeError,
                "Redis remoto deve usar rediss",
            ):
                monitor.create_app(
                    {
                        "TESTING": False,
                        "SECRET_KEY": "test-key",
                        "DATABASE": str(
                            Path(self.temp_dir.name) / "redis-test.sqlite"
                        ),
                        "BOOTSTRAP_ADMIN_USERNAME": "admin",
                        "BOOTSTRAP_ADMIN_PASSWORD": "secure-test-password",
                    }
                )

    def test_smtp_ssl_uses_verified_tls_context(self) -> None:
        environment = {
            "NETMON_SMTP_HOST": "smtp.test",
            "NETMON_SMTP_PORT": "465",
            "NETMON_SMTP_FROM": "monitor@test.local",
            "NETMON_SMTP_TO": "admin@test.local",
            "NETMON_SMTP_SSL": "1",
            "NETMON_SMTP_TLS": "0",
        }
        with patch.dict(monitor.os.environ, environment):
            with patch.object(monitor.smtplib, "SMTP_SSL") as smtp_ssl:
                result = self.application.extensions["send_email_alert"](
                    "Teste",
                    "Mensagem",
                )
        self.assertTrue(result)
        context = smtp_ssl.call_args.kwargs["context"]
        self.assertEqual(
            context.verify_mode,
            monitor.ssl.CERT_REQUIRED,
        )

    def test_admin_config_persists_telegram_and_smtp(self) -> None:
        self.login("admin", "secure-test-password")
        response = self.client.post(
            "/admin/config",
            data={
                "csrf_token": self.token(),
                "telegram_chat_id": "-100123",
                "telegram_token": "new-token",
                "smtp_host": "smtp.test",
                "smtp_port": "587",
                "smtp_from": "monitor@test.local",
                "smtp_to": "admin@test.local",
                "smtp_user": "monitor",
                "smtp_password": "smtp-password",
                "smtp_tls": "1",
                "smtp_ssl": "0",
                "monitor_interval": "90",
                "queue_enabled": "0",
                "redis_url": "redis://127.0.0.1:6379/0",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query(
                "SELECT value FROM settings WHERE key = ?", ("telegram_chat_id",)
            )[0],
            "-100123",
        )
        self.assertEqual(
            self.query(
                "SELECT value FROM settings WHERE key = ?", ("telegram_token",)
            )[0],
            "new-token",
        )
        self.assertEqual(
            self.query(
                "SELECT value FROM settings WHERE key = ?", ("smtp_host",)
            )[0],
            "smtp.test",
        )

    def test_brand_name_and_logo_are_editable(self) -> None:
        self.login("admin", "secure-test-password")
        branding_folder = Path(self.temp_dir.name) / "branding"
        with patch.object(monitor, "BRANDING_FOLDER", branding_folder):
            response = self.client.post(
                "/admin/config",
                data={
                    "csrf_token": self.token(),
                    "system_name": "NOC da Empresa",
                    "system_logo": (io.BytesIO(b"fake-png"), "logo.png"),
                },
                content_type="multipart/form-data",
            )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.query(
                "SELECT value FROM settings WHERE key = 'system_name'",
            )[0],
            "NOC da Empresa",
        )
        logo = self.query(
            "SELECT value FROM settings WHERE key = 'system_logo'",
        )[0]
        self.assertTrue(logo.endswith("_logo.png"))
        page = self.client.get("/admin/config").get_data(as_text=True)
        self.assertIn("NOC da Empresa", page)
        self.assertIn("branding/" + logo, page)

    def test_admin_map_shows_equipment_type_and_ping(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        for name, address, device_type in (
            ("Servidor", "192.168.10.2", "server"),
            ("Impressora", "192.168.10.3", "printer"),
            ("Câmera", "192.168.11.4", "camera"),
        ):
            self.client.post(
                "/admin/hosts",
                data={
                    "csrf_token": self.token(),
                    "name": name,
                    "address": address,
                    "device_type": device_type,
                    "client_id": str(client_id),
                },
            )

        with patch.object(monitor, "ping_host", return_value=(True, "5 ms", None)):
            response = self.client.get("/admin/map")

        page = response.get_data(as_text=True)
        self.assertIn("network-map-canvas", page)
        self.assertIn("Arraste os equipamentos", page)
        self.assertIn("Servidor", page)
        self.assertIn("5 ms", page)
        self.assertIn("dashboard-menu", page)
        self.assertIn("Telegram:", page)
        self.assertIn("E-mail:", page)
        self.assertIn('aria-label="Diminuir zoom"', page)
        self.assertIn('aria-label="Aumentar zoom"', page)
        self.assertIn("zoom.js", page)
        self.assertIn("map.js", page)

    def test_admin_can_link_hosts_and_save_map_positions(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        for name, address in (
            ("Roteador", "192.168.10.1"),
            ("Servidor", "192.168.10.2"),
        ):
            self.client.post(
                "/admin/hosts",
                data={
                    "csrf_token": self.token(),
                    "name": name,
                    "address": address,
                    "device_type": "router" if name == "Roteador" else "server",
                    "client_id": str(client_id),
                },
            )
        host_ids = [
            self.query("SELECT id FROM hosts ORDER BY id LIMIT 1")[0],
            self.query("SELECT id FROM hosts ORDER BY id LIMIT 1 OFFSET 1")[0],
        ]

        response = self.client.post(
            "/admin/map/links",
            data={
                "csrf_token": self.token(),
                "source_id": str(host_ids[0]),
                "target_id": str(host_ids[1]),
            },
        )
        self.assertEqual(response.status_code, 302)
        link_id = self.query("SELECT id FROM host_links")[0]
        with patch.object(monitor, "ping_host", return_value=(True, "2 ms", None)):
            page = self.client.get("/admin/map").get_data(as_text=True)
        self.assertIn('class="map-link map-link-up"', page)

        response = self.client.post(
            "/admin/map/position",
            data={
                "csrf_token": self.token(),
                "host_id": str(host_ids[0]),
                "x": "700",
                "y": "350",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            self.query("SELECT map_x, map_y FROM hosts WHERE id = ?", (host_ids[0],)),
            (700.0, 350.0),
        )

        response = self.client.post(
            "/admin/map/position",
            data={
                "csrf_token": self.token(),
                "host_id": str(host_ids[0]),
                "x": "1001",
                "y": "350",
            },
        )
        self.assertEqual(response.status_code, 400)

        response = self.client.post(
            f"/admin/map/links/{link_id}/delete",
            data={"csrf_token": self.token()},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.query("SELECT COUNT(*) FROM host_links")[0], 0)

    def test_rejects_public_ip_and_non_admin_admin_page(self) -> None:
        self.login("admin", "secure-test-password")
        response = self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente2",
                "password": "client-test-password",
            },
        )
        self.assertEqual(response.status_code, 302)
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente2",)
        )[0]
        response = self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Host externo",
                "address": "8.8.8.8",
                "device_type": "router",
                "client_id": str(client_id),
            },
        )
        self.assertEqual(response.status_code, 302)
        count = self.query("SELECT COUNT(*) FROM hosts")[0]
        self.assertEqual(count, 0)

        self.login("cliente2", "client-test-password")
        self.assertEqual(self.client.get("/admin").status_code, 403)

    def test_public_internet_target_uses_ping_without_port_checks(self) -> None:
        self.login("admin", "secure-test-password")
        self.client.post(
            "/admin/clients",
            data={
                "csrf_token": self.token(),
                "username": "cliente1",
                "password": "client-test-password",
            },
        )
        client_id = self.query(
            "SELECT id FROM users WHERE username = ?", ("cliente1",)
        )[0]
        response = self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Conectividade externa",
                "address": "8.8.8.8",
                "device_type": "internet",
                "client_id": str(client_id),
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.query("SELECT COUNT(*) FROM hosts")[0], 1)

        with patch.object(monitor, "ping_host", return_value=(True, "18 ms", None)):
            with patch.object(monitor.socket, "create_connection") as connect:
                status = monitor.check_host("8.8.8.8")
        self.assertTrue(status["online"])
        self.assertEqual(status["ping_ms"], "18 ms")
        self.assertEqual(status["ports"], [])
        connect.assert_not_called()

        response = self.client.post(
            "/admin/hosts",
            data={
                "csrf_token": self.token(),
                "name": "Destino arbitrário",
                "address": "9.9.9.9",
                "device_type": "internet",
                "client_id": str(client_id),
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.query("SELECT COUNT(*) FROM hosts")[0], 1)

        self.login("cliente1", "client-test-password")
        with patch.object(monitor, "ping_host", return_value=(True, "18 ms", None)):
            dashboard = self.client.get("/dashboard").get_data(as_text=True)
        self.assertIn("Teste de conectividade ao DNS público por ping", dashboard)
        self.assertIn("18 ms", dashboard)
        self.assertNotIn("Portas monitoradas", dashboard)

    def test_rejects_post_without_csrf_token(self) -> None:
        response = self.client.post(
            "/login", data={"username": "admin", "password": "secure-test-password"}
        )
        self.assertEqual(response.status_code, 400)

    def test_host_check_reports_ping_and_only_configured_ports(self) -> None:
        def connect(address: tuple[str, int], timeout: float) -> object:
            if address[1] == 443:
                return nullcontext()
            raise ConnectionRefusedError

        with patch.object(monitor, "ping_host", return_value=(True, None, None)):
            with patch.object(monitor.socket, "create_connection", side_effect=connect):
                result = monitor.check_host("192.168.1.1")

        self.assertTrue(result["online"])
        self.assertEqual(
            [port["number"] for port in result["ports"]],
            [
                22, 53, 80, 443, 3389, 135, 139, 445, 2179, 1900,
                21, 23, 25, 110, 143, 389, 465, 587, 636, 8080,
                8443, 9100, 3306, 1433, 5432, 6379, 27017, 9200,
            ],
        )
        self.assertEqual(
            [port["number"] for port in result["ports"] if port["is_open"]],
            [443],
        )


if __name__ == "__main__":
    unittest.main()
