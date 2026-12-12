import json
import hashlib
import subprocess
import time
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from collections import Counter

root = Path.cwd()
plan_path = root / "evaluation/remaining_evaluation_plan_20261022T170027823595Z.json"

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

assert sha(plan_path) == (
    "037f787ac24228968d3b210f467017ba13346f64cda617ce90575e9615b50dec"
), "Evaluation plan changed."
plan = json.loads(plan_path.read_text(encoding="utf-8-sig"))
assert len(plan["cases"]) == 102

token = None
for line in (root / ".env").read_text(encoding="utf-8-sig").splitlines():
    if line.strip().startswith("WAF_ADMIN_TOKEN="):
        token = line.strip().split("=", 1)[1].strip().strip("'\"")
assert token

def api(port, path):
    request = Request(
        f"http://127.0.0.1:{port}" + path,
        headers={"Authorization": "Bearer " + token}
    )
    with urlopen(request, timeout=15) as response:
        return json.load(response)

routes = [
    ("crs_detection", 18080, None),
    ("crs_enforcement", 18081, None),
    ("experimental_gateway", 18083, 19001),
    ("layered_gateway", 18084, 19002)
]
statuses = {}
for name, _, admin_port in routes:
    if admin_port:
        status = api(admin_port, "/api/status")
        assert status["mode"] == "enforce"
        assert status["model_status"] == "demo_shadow"
        assert status["ml_enforcement"] is False
        statuses[name] = status

# Verify frozen model artifacts in both serving-bundle and source locations.
protocol = json.loads((
    root / "provenance/final_evaluation_protocol_20261021T170530374223Z.json"
).read_text(encoding="utf-8-sig"))
mapping = {
    "logistic_text": "logistic_text",
    "random_forest": "random_forest_without_percent",
    "hist_gradient_boosting": "boosting_without_percent"
}
frozen = {r["name"]: r["sha256"] for r in protocol["models"]}
for serving, original in mapping.items():
    assert sha(root / f"candidates/expansion_serving_bundle_v1/{serving}.joblib") == frozen[original]

started = datetime.now(timezone.utc)
stamp = started.strftime("%Y%m%dT%H%M%S%fZ")
folder = root / "reports" / f"remaining_evaluation_{stamp}"
folder.mkdir(parents=True, exist_ok=False)
(folder / "plan.json").write_bytes(plan_path.read_bytes())
(folder / "collector.py").write_bytes(Path(__file__).read_bytes())

def save(name, value):
    with (folder / name).open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, indent=2)
        handle.write("\n")

save("gateway_statuses.json", statuses)
rows = []
events = {}

try:
    for approach, port, admin_port in routes:
        for number, case in enumerate(plan["cases"], 1):
            name = approach + "_" + case["case_id"]
            target = case["path"]
            if case["raw_query"]:
                target += "?" + case["raw_query"]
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
            if admin_port is None:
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

            response_error = None
            if body_path.exists():
                try:
                    document = json.loads(body_path.read_bytes())
                    if isinstance(document, dict):
                        response_error = document.get("error")
                except (ValueError, UnicodeDecodeError):
                    pass

            rows.append({
                "approach": approach,
                "case_id": case["case_id"],
                "label": case["label"],
                "attack_class": case["attack_class"],
                "family_group": case["family_group"],
                "http_status": completed.stdout.strip(),
                "curl_exit_code": completed.returncode,
                "transport_error": completed.stderr.strip(),
                "request_id": request_id,
                "correlation_id": request_id if admin_port else correlation,
                "response_error": response_error
            })
            save("http_results.json", rows)
            print(
                approach, f"{number}/102", "|", case["case_id"],
                "| HTTP:", completed.stdout.strip(), flush=True
            )
            if completed.returncode:
                raise RuntimeError(
                    "Transport failure; partial evidence retained. "
                    "Do not automatically rerun this collection."
                )

        if admin_port:
            time.sleep(1)
            events[approach] = {
                e["id"]: e for e in api(admin_port, "/api/events?limit=500")
            }

    time.sleep(2)
    audits = {}
    for container in ("waf-crs", "waf-crs-blocking"):
        result = subprocess.run([
            "docker", "logs", "--since", started.isoformat(), container
        ], capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert result.returncode == 0, result.stderr
        log = result.stdout + "\n" + result.stderr
        (folder / f"{container}.log").write_text(log, encoding="utf-8")
        audits[container] = {}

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
                (v for k, v in headers.items() if k.lower() == "x-waf-test-id"),
                None
            )
            if correlation:
                audits[container].setdefault(correlation, []).append(transaction)

    for row in rows:
        approach = row["approach"]
        gateway = approach in {"experimental_gateway", "layered_gateway"}
        container = (
            "waf-crs" if approach in {"crs_detection", "experimental_gateway"}
            else "waf-crs-blocking"
        )
        event = events.get(approach, {}).get(row["request_id"])
        transactions = audits[container].get(row["correlation_id"], [])
        row["gateway_evidence"] = event
        row["crs_records"] = transactions
        threshold = any(
            str(message.get("details", {}).get("ruleId")) == "949110"
            for transaction in transactions
            for message in transaction.get("messages", [])
        )
        interrupted = any(
            transaction.get("is_interrupted") is True
            for transaction in transactions
        )
        row["crs_threshold_event"] = threshold

        if gateway and event is None:
            outcome = "gateway_audit_missing"
        elif gateway and event["effective_action"] == "BLOCK":
            assert row["response_error"] == "blocked_by_waf"
            assert row["http_status"] == "403"
            outcome = "gateway_block"
        elif interrupted:
            outcome = "crs_block"
        elif row["http_status"] in {"400", "403"}:
            outcome = "http_rejection_unresolved"
        else:
            outcome = "no_confirmed_security_block"

        row["outcome"] = outcome
        row["detection"] = (
            event["effective_action"] in {"ALERT", "BLOCK"}
            if gateway and event else
            threshold if not gateway and transactions else None
        )
        row["audit_gap"] = (
            event is None or (
                event["effective_action"] != "BLOCK" and not transactions
            )
        ) if gateway else not transactions

    save("linked_results.json", rows)

    print("\nFINAL COLLECTION SUMMARY")
    for approach, _, _ in routes:
        members = [r for r in rows if r["approach"] == approach]
        for label in ("benign", "malicious"):
            selected = [r for r in members if r["label"] == label]
            print(
                approach, "|", label,
                "| outcomes:", dict(Counter(r["outcome"] for r in selected)),
                "| detections:", sum(r["detection"] is True for r in selected),
                "| unknown detections:", sum(r["detection"] is None for r in selected),
                "| audit gaps:", sum(r["audit_gap"] for r in selected)
            )
finally:
    save("http_results.json", rows)
    save("checksums.json", {
        p.name: sha(p) for p in sorted(folder.iterdir())
        if p.is_file() and p.name != "checksums.json"
    })
    print("\nEvidence folder:", folder, flush=True)

print("Collected requests:", len(rows), "of 408")
print("Independent review pending. Models and policies unchanged.")
