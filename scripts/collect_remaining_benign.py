import json
import hashlib
import subprocess
import time
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request, urlopen

root = Path.cwd()
plan_path = root / "provenance/remaining_benign_plan_20261021T155614830820Z.json"
assert hashlib.sha256(plan_path.read_bytes()).hexdigest() == (
    "a92700c479d2dffc3dea5575b1ce6dd2b15ddfae09655878f8786376088d67c6"
), "Plan changed."

plan = json.loads(plan_path.read_text(encoding="utf-8-sig"))
assert plan["target_origin"] == "http://127.0.0.1:18082"
assert len(plan["cases"]) == 150
assert len({c["case_id"] for c in plan["cases"]}) == 150
assert all(
    c["method"] == "GET"
    and c["path"] == "/rest/products/search"
    and c["expected_label"] == "benign"
    for c in plan["cases"]
)

token = None
for line in (root / ".env").read_text(encoding="utf-8-sig").splitlines():
    if line.strip().startswith("WAF_ADMIN_TOKEN="):
        token = line.strip().split("=", 1)[1].strip().strip("'\"")
assert token, "Admin token not found."

def api(path):
    request = Request(
        "http://127.0.0.1:19000" + path,
        headers={"Authorization": "Bearer " + token}
    )
    with urlopen(request, timeout=15) as response:
        return json.load(response)

status = api("/api/status")
assert status.get("mode") == "enforce", "Expected enforce mode."

stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
folder = root / "reports" / f"remaining_benign_collection_{stamp}"
folder.mkdir(parents=True, exist_ok=False)
(folder / "plan.json").write_bytes(plan_path.read_bytes())
(folder / "collector.py").write_bytes(Path(__file__).read_bytes())

def save(name, value):
    (folder / name).write_text(
        json.dumps(value, indent=2) + "\n", encoding="utf-8"
    )

save("gateway_status.json", status)
rows = []
events_by_id = {}

def refresh_events():
    events = api("/api/events?limit=500")
    assert isinstance(events, list), "Unexpected events response."
    events_by_id.update({e["id"]: e for e in events})

try:
    for number, case in enumerate(plan["cases"], 1):
        case_id = case["case_id"]
        url = plan["target_origin"] + case["path"] + "?" + case["raw_query"]
        body_path = folder / f"{case_id}_response.bin"
        headers_path = folder / f"{case_id}_headers.txt"

        completed = subprocess.run([
            "curl.exe", "--connect-timeout", "5", "--max-time", "15",
            "-sS", "--trace-ascii", str(folder / f"{case_id}_trace.txt"),
            "-D", str(headers_path), "-o", str(body_path),
            "-w", "%{http_code}", url
        ], capture_output=True, text=True)

        request_id = None
        if headers_path.exists():
            for line in headers_path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                if line.lower().startswith("x-waf-request-id:"):
                    request_id = line.split(":", 1)[1].strip()

        response = None
        if body_path.exists():
            try:
                response = json.loads(body_path.read_bytes())
            except (ValueError, UnicodeDecodeError):
                pass

        product_ids = None
        if isinstance(response, dict) and isinstance(response.get("data"), list):
            product_ids = sorted(
                p["id"] for p in response["data"]
                if isinstance(p, dict) and "id" in p
            )

        row = dict(case)
        row.update({
            "url": url,
            "collected_utc": datetime.now(timezone.utc).isoformat(),
            "http_status": completed.stdout.strip(),
            "curl_exit_code": completed.returncode,
            "transport_error": completed.stderr.strip(),
            "request_id": request_id,
            "response_status": (
                response.get("status") if isinstance(response, dict) else None
            ),
            "response_error": (
                response.get("error") if isinstance(response, dict) else None
            ),
            "product_ids": product_ids
        })
        rows.append(row)
        save("results.json", rows)
        print(
            f"{number}/150 | {case_id} | HTTP: {row['http_status']}",
            flush=True
        )

        if completed.returncode != 0:
            raise RuntimeError(
                "Transport failure; partial evidence retained. "
                "Do not automatically repeat the batch."
            )
        if number % 25 == 0:
            refresh_events()
            save("audit_records.json", list(events_by_id.values()))

    for attempt in range(5):
        refresh_events()
        missing = [
            r for r in rows
            if not r["request_id"] or r["request_id"] not in events_by_id
        ]
        if not missing:
            break
        time.sleep(1)

finally:
    for row in rows:
        row["gateway_evidence"] = events_by_id.get(row["request_id"])
    save("linked_results.json", rows)

    fingerprints = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(folder.iterdir()) if p.is_file()
    }
    save("checksums.json", fingerprints)
    print("\nEvidence folder:", folder)

from collections import Counter
print("Collected:", len(rows))
print("HTTP statuses:", dict(Counter(r["http_status"] for r in rows)))
print("Missing audit records:", len(missing))
print("Gateway actions:", dict(Counter(
    r["gateway_evidence"]["effective_action"]
    for r in rows if r["gateway_evidence"]
)))
print("Labels pending review. Training data and models unchanged.")
