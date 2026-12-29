import argparse
import os
import sqlite3
from datetime import datetime
from pathlib import Path


parser = argparse.ArgumentParser(description="Backup SQLite do Rede Monitor")
parser.add_argument(
    "--database",
    default=os.environ.get(
        "NETMON_DATABASE",
        str(Path(__file__).parent / "instance" / "netmon.sqlite"),
    ),
)
parser.add_argument(
    "--output",
    default=str(Path(__file__).parent / "backups"),
)
args = parser.parse_args()
output_dir = Path(args.output)
output_dir.mkdir(parents=True, exist_ok=True)
timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
backup_path = output_dir / f"netmon-{timestamp}.sqlite"
source = sqlite3.connect(args.database)
target = sqlite3.connect(backup_path)
source.backup(target)
target.close()
source.close()
print(backup_path)
