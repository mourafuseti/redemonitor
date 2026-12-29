import re
import sqlite3
import tempfile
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
        self.assertEqual(
            self.query("SELECT COUNT(*) FROM measurements")[0], 1
        )
        self.assertEqual(
            self.query("SELECT ping_ms FROM measurements")[0], 3.0
        )
        host_id = self.query("SELECT id FROM hosts")[0]
        history = self.client.get(f"/history/{host_id}")
        self.assertEqual(history.status_code, 200)
        self.assertIn("latency-chart", history.get_data(as_text=True))
        self.assertIn("history-data", history.get_data(as_text=True))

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
            response = self.client.get("/admin")

        page = response.get_data(as_text=True)
        self.assertIn("network-map-canvas", page)
        self.assertIn("Arraste os equipamentos", page)
        self.assertIn("Servidor", page)
        self.assertIn("5 ms", page)
        self.assertIn("dashboard-menu", page)
        self.assertIn('aria-label="Diminuir zoom"', page)
        self.assertIn('aria-label="Aumentar zoom"', page)
        self.assertIn("zoom.js", page)
        self.assertIn("map.js", page)
        self.assertLess(
            page.index('<section class="panel network-map"'),
            page.index('<div class="admin-grid" id="admin-forms">'),
        )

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
            page = self.client.get("/admin").get_data(as_text=True)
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
            [22, 53, 80, 443, 3389],
        )
        self.assertEqual(
            [port["number"] for port in result["ports"] if port["is_open"]],
            [443],
        )


if __name__ == "__main__":
    unittest.main()
