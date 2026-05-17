import json
import os
from datetime import datetime, timezone

def write_audit_log(record: dict, path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    record = dict(record)
    record["timestamp"] = datetime.now(timezone.utc).isoformat()
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")