import hashlib
import os
import secrets
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from playwright.sync_api import sync_playwright
from werkzeug.security import generate_password_hash


ROOT = Path(__file__).parent
OUTPUT = ROOT / "static" / "screenshots"
OUTPUT.mkdir(parents=True, exist_ok=True)
DATABASE = Path(
    os.environ.get("NETMON_DATABASE", str(ROOT / "instance" / "netmon.sqlite"))
)
BASE_URL = os.environ.get("NETMON_CAPTURE_BASE_URL", "http://127.0.0.1:5000")
ADMIN_PASSWORD = os.environ.get("NETMON_CAPTURE_ADMIN_PASSWORD", "")
CLIENT_USERNAME = "captura_cliente"
CLIENT_PASSWORD = "Captura12345@"


def create_temp_client() -> tuple[int, int]:
    database = sqlite3.connect(DATABASE)
    database.execute("PRAGMA foreign_keys = ON")
    database.execute(
        "DELETE FROM users WHERE username = ?", (CLIENT_USERNAME,)
    )
    cursor = database.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        (
            CLIENT_USERNAME,
            generate_password_hash(CLIENT_PASSWORD),
            "client",
        ),
    )
    client_id = cursor.lastrowid
    address = "192.168.250.10"
    while database.execute(
        "SELECT 1 FROM hosts WHERE address = ?", (address,)
    ).fetchone():
        parts = address.split(".")
        parts[-1] = str(int(parts[-1]) + 1)
        address = ".".join(parts)
    cursor = database.execute(
        "INSERT INTO hosts (name, address, device_type, user_id) "
        "VALUES (?, ?, ?, ?)",
        ("Captura servidor", address, "server", client_id),
    )
    host_id = cursor.lastrowid
    database.commit()
    database.close()
    return client_id, host_id


def delete_temp_client(client_id: int) -> None:
    database = sqlite3.connect(DATABASE)
    database.execute("PRAGMA foreign_keys = ON")
    database.execute("DELETE FROM users WHERE id = ?", (client_id,))
    database.commit()
    database.close()


def create_reset_token() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
    database = sqlite3.connect(DATABASE)
    user_id = database.execute(
        "SELECT id FROM users WHERE username = 'admin'"
    ).fetchone()[0]
    database.execute(
        "INSERT INTO password_reset_tokens "
        "(token_hash, user_id, expires_at) VALUES (?, ?, ?)",
        (token_hash, user_id, expires_at),
    )
    database.commit()
    database.close()
    return token, token_hash


def delete_reset_token(token_hash: str) -> None:
    database = sqlite3.connect(DATABASE)
    database.execute(
        "DELETE FROM password_reset_tokens WHERE token_hash = ?",
        (token_hash,),
    )
    database.commit()
    database.close()


def login(page, username: str, password: str) -> None:
    page.goto(f"{BASE_URL}/login", wait_until="networkidle")
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("button[type=submit]")
    page.wait_for_load_state("networkidle")


def capture(page, name: str, url: str) -> None:
    page.goto(url, wait_until="networkidle")
    page.screenshot(
        path=str(OUTPUT / f"{name}.png"),
        full_page=True,
    )


def main() -> int:
    if not ADMIN_PASSWORD:
        print("Defina NETMON_CAPTURE_ADMIN_PASSWORD.", file=sys.stderr)
        return 2
    client_id, temp_host_id = create_temp_client()
    reset_token, reset_token_hash = create_reset_token()
    database = sqlite3.connect(DATABASE)
    first_host = database.execute(
        "SELECT id FROM hosts ORDER BY id LIMIT 1"
    ).fetchone()
    database.close()
    host_id = os.environ.get(
        "NETMON_CAPTURE_HOST_ID",
        str(first_host[0] if first_host else temp_host_id),
    )
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            context = browser.new_context(
                viewport={"width": 1440, "height": 1000},
            )
            page = context.new_page()
            capture(page, "login", f"{BASE_URL}/login")
            login(page, CLIENT_USERNAME, CLIENT_PASSWORD)
            capture(page, "dashboard-cliente", f"{BASE_URL}/dashboard")
            context.clear_cookies()
            page.goto(f"{BASE_URL}/login", wait_until="networkidle")
            login(page, "admin", ADMIN_PASSWORD)
            capture(page, "admin", f"{BASE_URL}/admin")
            capture(page, "mapa", f"{BASE_URL}/mapa")
            capture(page, "noc", f"{BASE_URL}/noc")
            capture(page, "health", f"{BASE_URL}/health")
            capture(page, "history", f"{BASE_URL}/history/{host_id}")
            capture(page, "audit", f"{BASE_URL}/audit")
            capture(page, "2fa-setup", f"{BASE_URL}/2fa/setup")
            capture(page, "forgot", f"{BASE_URL}/forgot")
            capture(page, "reset", f"{BASE_URL}/reset/{reset_token}")
            browser.close()
    finally:
        delete_temp_client(client_id)
        delete_reset_token(reset_token_hash)
    print(f"Capturas salvas em {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
