import json
import hashlib
import subprocess
import time
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from collections import Counter

root = Path.cwd()
plan_path = root / (
    "evaluation/final_test_preparation_20261021T170659713607Z/"
    "layered_regression_plan_v1.json"
)
assert hashlib.sha256(plan_path.read_bytes()).hexdigest() == (
    "6cd16623d53ce193811d3de7dd7f942f552b023448f275d87b6a590b89a72223"
)
plan = json.loads(plan_path.read_text(encoding="utf-8-sig"))
assert len(plan["cases"]) == 58

token = None
for line in (root / ".env").read_text(encoding="utf-8-sig").splitlines():
    if line.strip().startswith("WAF_ADMIN_TOKEN="):
        token = line.strip().split("=", 1)[1].strip().strip("'\"")
assert token

def api(path):
    request = Request(
        "http://127.0.0.1:19002" + path,
        headers={"Authorization": "Bearer " + token}
    )
    with urlopen(request, timeout=15) as response:
        return json.load(response)

status = api("/api/status")
assert status["mode"] == "enforce"
assert status["model_status"] == "demo_shadow"
assert status["ml_enforcement"] is False

started = datetime.now(timezone.utc)
stamp = started.strftime("%Y%m%dT%H%M%S%fZ")
folder = root / "reports" / f"layered_regression_{stamp}"
folder.mkdir(parents=True, exist_ok=False)
(folder / "plan.json").write_bytes(plan_path.read_bytes())

def save(name, value):
    with (folder / name).open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2)
        handle.write("\n")

save("gateway_status.json", status)
rows = []

for number, case in enumerate(plan["cases"], 1):
    name = case["case_id"]
    target = case["path"]
    if case["raw_query"]:
        target += "?" + case["raw_query"]

    headers_path = folder / f"{name}_headers.txt"
    body_path = folder / f"{name}_response.bin"
    completed = subprocess.run([
        "curl.exe", "--path-as-is",
        "--connect-timeout", "5", "--max-time", "15",
        "-sS", "-H", "Host: localhost:18080",
        "--trace-ascii", str(folder / f"{name}_trace.txt"),
        "-D", str(headers_path), "-o", str(body_path),
        "-w", "%{http_code}",
        "http://127.0.0.1:18084" + target
    ], capture_output=True, text=True)

    request_id = None
    if headers_path.exists():
        for line in headers_path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            if line.lower().startswith("x-waf-request-id:"):
                request_id = line.split(":", 1)[1].strip()

    response_error = None
    if body_path.exists():
        try:
            document = json.loads(body_path.read_bytes())
            if isinstance(document, dict):
                response_error = document.get("error")
        except (ValueError, UnicodeDecodeError):
            pass

    rows.append({
        "case_id": name,
        "category": case["comparison_category"],
        "label": case["label"],
        "http_status": completed.stdout.strip(),
        "curl_exit_code": completed.returncode,
        "transport_error": completed.stderr.strip(),
        "request_id": request_id,
        "response_error": response_error
    })
    save("http_results.json", rows)
    print(f"{number}/58 | {name} | HTTP: {completed.stdout.strip()}", flush=True)
    if completed.returncode:
        raise SystemExit("Transport failure. Partial evidence saved: " + str(folder))

time.sleep(2)
events = {e["id"]: e for e in api("/api/events?limit=500")}

logs = subprocess.run([
    "docker", "logs", "--since", started.isoformat(), "waf-crs-blocking"
], capture_output=True, text=True, encoding="utf-8", errors="replace")
assert logs.returncode == 0, logs.stderr
log_text = logs.stdout + "\n" + logs.stderr
(folder / "crs-blocking.log").write_text(log_text, encoding="utf-8")

transactions = {}
for line in log_text.splitlines():
    position = line.find('{"transaction":')
    if position < 0:
        continue
    try:
        transaction = json.loads(line[position:])["transaction"]
    except (ValueError, KeyError):
        continue
    headers = transaction.get("request", {}).get("headers", {})
    correlation = next(
        (v for k, v in headers.items() if k.lower() == "x-waf-test-id"),
        None
    )
    if correlation:
        transactions.setdefault(correlation, []).append(transaction)

for row in rows:
    event = events.get(row["request_id"])
    records = transactions.get(row["request_id"], [])
    row["gateway_evidence"] = event
    row["downstream_crs_records"] = records

    if event is None:
        attribution = "gateway_audit_missing"
    elif event["effective_action"] == "BLOCK":
        assert row["response_error"] == "blocked_by_waf"
        assert row["http_status"] == "403"
        attribution = "gateway_block"
    elif any(t.get("is_interrupted") is True for t in records):
        attribution = "downstream_crs_block"
    elif row["http_status"] in {"400", "403"}:
        attribution = "http_rejection_unresolved"
    else:
        attribution = "no_confirmed_security_block"
    row["attribution"] = attribution

save("linked_results.json", rows)

print("\nREGRESSION SUMMARY")
for category in sorted({r["category"] for r in rows}):
    members = [r for r in rows if r["category"] == category]
    print(category, "|", dict(Counter(r["attribution"] for r in members)))

missing_gateway = sum(r["gateway_evidence"] is None for r in rows)
missing_forwarded_crs = sum(
    r["gateway_evidence"] is not None
    and r["gateway_evidence"]["effective_action"] != "BLOCK"
    and not r["downstream_crs_records"]
    for r in rows
)
print("Missing gateway audits:", missing_gateway)
print("Forwarded requests without CRS audit:", missing_forwarded_crs)

save("checksums.json", {
    p.name: hashlib.sha256(p.read_bytes()).hexdigest()
    for p in sorted(folder.iterdir())
    if p.is_file() and p.name != "checksums.json"
})
print("Saved:", folder)
print("Known-case regression only. Models and policies unchanged.")
