#!/usr/bin/env python3
import json
from pathlib import Path
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix="cfd-log-") as directory:
    for _ in range(2):
        subprocess.run([sys.argv[1], directory], stderr=subprocess.DEVNULL, check=True)
        files = list(Path(directory).glob("*.log"))
        assert len([f for f in files if f.name != "cloudflared.log"]) == 5
        assert all(f.stat().st_size <= 1048576 for f in files)
        for file in files:
            for line in file.read_text().splitlines():
                json.loads(line)
print("log rotation/restart/JSON: PASS")
