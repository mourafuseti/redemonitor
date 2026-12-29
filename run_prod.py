import os

from waitress import serve

from app import create_app


host = os.environ.get("NETMON_PROD_HOST", "127.0.0.1")
port = int(os.environ.get("NETMON_PROD_PORT", "5000"))
os.environ["NETMON_SCHEDULER"] = "1"
serve(create_app(), host=host, port=port)
