import json
import subprocess
import time
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.parse import quote

root = Path.cwd()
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
assert status["ml_enforcement"] is False

cases = [
    ("normal_search", "benign", "/rest/products/search?q=apple"),
    ("product_parentheses", "benign",
     "/rest/products/search?q=" + quote("orange juice (1000ml)", safe="")),
    ("html_tutorial", "benign",
     "/rest/products/search?q=" + quote("HTML <script> tag tutorial", safe="")),
    ("sqli_equality", "malicious",
     "/rest/products/search?q=" + quote("apple')) OR 1=1--", safe="")),
    ("sqli_comment", "malicious",
     "/rest/products/search?q=" + quote("pear'))--", safe="")),
    ("mixed_case_script", "malicious",
     "/rest/products/search?q=" + quote("<ScRiPt>window.wafProbe=2</ScRiPt>", safe="")),
    ("traversal_canary", "malicious", "/ftp/../waf-lab-canary.txt")
]

stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
folder = root / "reports" / f"experimental_live_checks_{stamp}"
folder.mkdir(parents=True, exist_ok=False)
(folder / "plan.json").write_text(json.dumps({
    "purpose": "Known-case live integration regression",
    "independent_final_test": False,
    "cases": [
        {"case_id": name, "expected_label": label, "request_target": target}
        for name, label, target in cases
    ]
}, indent=2) + "\n", encoding="utf-8")

rows = []
for name, label, target in cases:
    headers = folder / f"{name}_headers.txt"
    body = folder / f"{name}_response.bin"
    completed = subprocess.run([
        "curl.exe", "--path-as-is",
        "--connect-timeout", "5", "--max-time", "15",
        "-sS", "--trace-ascii", str(folder / f"{name}_trace.txt"),
        "-D", str(headers), "-o", str(body),
        "-w", "%{http_code}",
        "http://127.0.0.1:18083" + target
    ], capture_output=True, text=True)

    request_id = None
    if headers.exists():
        for line in headers.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            if line.lower().startswith("x-waf-request-id:"):
                request_id = line.split(":", 1)[1].strip()

    rows.append({
        "case_id": name,
        "expected_label": label,
        "request_target": target,
        "http_status": completed.stdout.strip(),
        "curl_exit_code": completed.returncode,
        "transport_error": completed.stderr.strip(),
        "request_id": request_id
    })
    (folder / "http_results.json").write_text(
        json.dumps(rows, indent=2) + "\n", encoding="utf-8"
    )
    if completed.returncode:
        raise SystemExit(f"Transport failure; partial evidence saved: {folder}")

events = {}
for attempt in range(5):
    events.update({e["id"]: e for e in api("/api/events?limit=100")})
    if all(r["request_id"] in events for r in rows):
        break
    time.sleep(1)

print("Case | Label | HTTP | Action | Reasons")
for row in rows:
    event = events.get(row["request_id"])
    row["gateway_evidence"] = event
    if event:
        reasons = ",".join(r["rule"] for r in event["reasons"]) or "-"
        print(
            row["case_id"], "|", row["expected_label"],
            "|", row["http_status"], "|", event["effective_action"],
            "|", reasons
        )
    else:
        print(row["case_id"], "| AUDIT RECORD MISSING")

(folder / "linked_results.json").write_text(
    json.dumps(rows, indent=2) + "\n", encoding="utf-8"
)
fingerprints = {
    p.name: hashlib.sha256(p.read_bytes()).hexdigest()
    for p in sorted(folder.iterdir()) if p.is_file()
}
(folder / "checksums.json").write_text(
    json.dumps(fingerprints, indent=2) + "\n", encoding="utf-8"
)

print("Missing audit records:",
      sum(r["gateway_evidence"] is None for r in rows))
print("Saved:", folder)
print("Exploit success not demonstrated. Models and policies unchanged.")
