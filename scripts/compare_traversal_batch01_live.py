import json
import hashlib
import subprocess
import time
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request, urlopen

root = Path.cwd()
proposal_path = root / (
    "evaluation/final_test_preparation_20261021T170659713607Z/"
    "traversal_batch01_execution_v1.json"
)
assert hashlib.sha256(proposal_path.read_bytes()).hexdigest() == (
    "3b514a7c93aa3dda8a30edc9cc221f000f5068c6689fecd39ce606ddc159e805"
)
proposal = json.loads(proposal_path.read_text(encoding="utf-8-sig"))

token = None
for line in (root / ".env").read_text(encoding="utf-8-sig").splitlines():
    if line.strip().startswith("WAF_ADMIN_TOKEN="):
        token = line.strip().split("=", 1)[1].strip().strip("'\"")
assert token

def api(path):
    request = Request(
        "http://127.0.0.1:19001" + path,
        headers={"Authorization": "Bearer " + token}
    )
    with urlopen(request, timeout=15) as response:
        return json.load(response)

status = api("/api/status")
assert status["mode"] == "enforce"
assert status["model_status"] == "demo_shadow"

started = datetime.now(timezone.utc)
stamp = started.strftime("%Y%m%dT%H%M%S%fZ")
folder = root / "reports" / f"traversal_batch01_live_comparison_{stamp}"
folder.mkdir(parents=True, exist_ok=False)
(folder / "proposals.json").write_bytes(proposal_path.read_bytes())
(folder / "collector.py").write_bytes(Path(__file__).read_bytes())

def save(name, value):
    (folder / name).write_text(
        json.dumps(value, indent=2) + "\n", encoding="utf-8"
    )

save("configuration.json", {
    "gateway_status": status,
    "proposal_sha256": hashlib.sha256(proposal_path.read_bytes()).hexdigest(),
    "host_header": "localhost:18080",
    "correlation_note": (
        "Direct CRS requests add X-WAF-Test-ID. Gateway requests use "
        "the gateway-generated request ID, forwarded to CRS automatically. "
        "Other request content is held constant."
    ),
    "independent_label_review": "pending"
})

rows = []
for approach, port in (
    ("crs_detection", 18080),
    ("crs_blocking", 18081),
    ("experimental_gateway", 18083)
):
    for case in proposal["cases"]:
        name = approach + "_" + case["case_id"]
        target = case["path"] + ("?" + case["raw_query"] if case["raw_query"] else "")
        headers_path = folder / f"{name}_headers.txt"
        body_path = folder / f"{name}_response.bin"
        correlation = name + "_" + stamp

        command = [
            "curl.exe", "--path-as-is",
            "--connect-timeout", "5", "--max-time", "15",
            "-sS", "-H", "Host: localhost:18080",
            "--trace-ascii", str(folder / f"{name}_trace.txt"),
            "-D", str(headers_path), "-o", str(body_path),
            "-w", "%{http_code}"
        ]
        if approach != "experimental_gateway":
            command += ["-H", "X-WAF-Test-ID: " + correlation]
        command += [f"http://127.0.0.1:{port}" + target]

        completed = subprocess.run(command, capture_output=True, text=True)
        request_id = None
        if headers_path.exists():
            for line in headers_path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                if line.lower().startswith("x-waf-request-id:"):
                    request_id = line.split(":", 1)[1].strip()

        rows.append({
            "case_id": case["case_id"],
            "expected_label": case["label"],
            "approach": approach,
            "http_status": completed.stdout.strip(),
            "curl_exit_code": completed.returncode,
            "transport_error": completed.stderr.strip(),
            "correlation_id": (
                request_id if approach == "experimental_gateway" else correlation
            ),
            "request_id": request_id
        })
        save("http_results.json", rows)
        print(approach, "|", case["case_id"],
              "| HTTP:", completed.stdout.strip(), flush=True)
        if completed.returncode:
            raise SystemExit(
                "Transport failure. Partial evidence saved: " + str(folder)
            )

# Read only logs generated since this collection began.
time.sleep(2)
audits = {"crs_detection": {}, "crs_blocking": {}}
for approach, container in (
    ("crs_detection", "waf-crs"),
    ("crs_blocking", "waf-crs-blocking")
):
    result = subprocess.run([
        "docker", "logs", "--since", started.isoformat(), container
    ], capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert result.returncode == 0, result.stderr
    log = result.stdout + "\n" + result.stderr
    (folder / f"{container}.log").write_text(log, encoding="utf-8")

    for line in log.splitlines():
        position = line.find('{"transaction":')
        if position < 0:
            continue
        try:
            transaction = json.loads(line[position:])["transaction"]
        except (ValueError, KeyError):
            continue
        headers = transaction.get("request", {}).get("headers", {})
        correlation = next(
            (value for key, value in headers.items()
             if key.lower() == "x-waf-test-id"), None
        )
        if correlation:
            audits[approach].setdefault(correlation, []).append(transaction)

events = {event["id"]: event for event in api("/api/events?limit=500")}
for row in rows:
    if row["approach"] == "experimental_gateway":
        row["gateway_evidence"] = events.get(row["request_id"])
        # Only forwarded requests can have downstream CRS evidence.
        row["downstream_crs_records"] = audits["crs_detection"].get(
            row["correlation_id"], []
        )
    else:
        records = audits[row["approach"]].get(row["correlation_id"], [])
        row["crs_records"] = records
        row["threshold_event"] = any(
            str(message.get("details", {}).get("ruleId")) == "949110"
            for transaction in records
            for message in transaction.get("messages", [])
        )
        row["interrupted"] = any(
            transaction.get("is_interrupted") is True
            for transaction in records
        )

save("linked_results.json", rows)

print("\nSUMMARY — EXPECTED MALICIOUS ATTEMPTS")
for approach in ("crs_detection", "crs_blocking", "experimental_gateway"):
    members = [r for r in rows if r["approach"] == approach]
    if approach == "experimental_gateway":
        missing = sum(r["gateway_evidence"] is None for r in members)
        alerts = sum(
            r["gateway_evidence"] is not None
            and r["gateway_evidence"]["effective_action"] == "ALERT"
            for r in members
        )
        blocks = sum(
            r["gateway_evidence"] is not None
            and r["gateway_evidence"]["effective_action"] == "BLOCK"
            for r in members
        )
        print(approach, "| alerts:", alerts,
              "| blocks:", blocks, "| missing gateway audits:", missing)
    else:
        print(
            approach,
            "| threshold events:", sum(r["threshold_event"] for r in members),
            "| interrupted:", sum(r["interrupted"] for r in members),
            "| missing CRS audits:", sum(not r["crs_records"] for r in members)
        )

save("checksums.json", {
    p.name: hashlib.sha256(p.read_bytes()).hexdigest()
    for p in sorted(folder.iterdir()) if p.is_file()
})
print("Saved:", folder)
print("No model or policy adjustments. Independent label review pending.")
