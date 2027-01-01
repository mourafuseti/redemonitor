import os
from pathlib import Path
import secrets

from waitress import serve

from app import create_app


host = os.environ.get("NETMON_PROD_HOST", "127.0.0.1")
port = int(os.environ.get("NETMON_PROD_PORT", "5000"))
os.environ["NETMON_SCHEDULER"] = "1"
secret_file = Path(__file__).parent / "instance" / "secret.key"
if os.environ.get("NETMON_SECRET_KEY"):
    secret = os.environ["NETMON_SECRET_KEY"]
else:
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if secret_file.exists():
        secret = secret_file.read_text(encoding="utf-8").strip()
    else:
        secret = secrets.token_hex(32)
        secret_file.write_text(secret, encoding="utf-8")
    os.environ["NETMON_SECRET_KEY"] = secret
serve(create_app(), host=host, port=port)
