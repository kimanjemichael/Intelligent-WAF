import json
import time
import math
import hashlib
import shutil
import subprocess
import platform
import http.client
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

root = Path.cwd()
stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
folder = root / "reports" / f"latency_repeated_c1_{stamp}"
folder.mkdir(parents=True, exist_ok=False)
shutil.copyfile(Path(__file__), folder / "benchmark.py")

paths = [
    ("direct_juice_shop", 3000),
    ("crs_detection_only", 18080),
    ("original_gateway_plus_crs", 18082),
    ("experimental_gateway_plus_crs", 18083)
]
headers = {
    "Host": "localhost:18080",
    "User-Agent": "waf-latency-repeated/1",
    "Accept": "*/*"
}
target = "/rest/products/search?q=apple"
warmup, measured = 100, 1000
records, summaries = [], []

def save(name, value):
    (folder / name).write_text(
        json.dumps(value, indent=2) + "\n", encoding="utf-8"
    )

def command(arguments):
    try:
        result = subprocess.run(
            arguments, capture_output=True, text=True, timeout=30
        )
        return {
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr
        }
    except Exception as error:
        return {"error": str(error)}

def resource_snapshot():
    return command([
        "docker", "stats", "--no-stream",
        "--format", "{{json .}}",
        "waf-juice-shop", "waf-crs",
        "intelligent-waf-app-gateway-1",
        "intelligent-waf-eval-gateway-eval-1"
    ])

def percentile(values, p):
    values = sorted(values)
    position = (len(values) - 1) * p
    lo, hi = math.floor(position), math.ceil(position)
    return values[lo] + (values[hi] - values[lo]) * (position - lo)

orders = [
    paths,
    paths[1:] + paths[:1],
    paths[2:] + paths[:2]
]
save("plan.json", {
    "purpose": "Repeated rate-capped latency benchmark, concurrency 1",
    "warmup_per_path_per_repeat": warmup,
    "measured_per_path_per_repeat": measured,
    "request_start_rate_cap": 10,
    "concurrency": 1,
    "orders": [[name for name, _ in order] for order in orders],
    "request_target": target,
    "headers": headers,
    "python": platform.python_version(),
    "platform": platform.platform(),
    "limitations": [
        "Single benign endpoint workload",
        "Three rotated orders do not fully balance four path positions",
        "Not a maximum-throughput measurement",
        "Resource snapshots are observations, not continuous profiling",
        "No concurrency 2 or 4 in this phase"
    ]
})

# Save image identities and limits without dumping container environment secrets.
containers = [
    "waf-juice-shop", "waf-crs",
    "intelligent-waf-app-gateway-1",
    "intelligent-waf-eval-gateway-eval-1"
]
save("container_configuration.json", {
    name: command([
        "docker", "inspect", "--format",
        '{"id":"{{.Id}}","image":"{{.Image}}","memory":{{.HostConfig.Memory}},"nano_cpus":{{.HostConfig.NanoCpus}}}',
        name
    ]) for name in containers
})

try:
    for repeat, order in enumerate(orders, 1):
        for name, port in order:
            print(f"\nRepeat {repeat}/3: {name}", flush=True)
            resource_before = resource_snapshot()
            connection = http.client.HTTPConnection(
                "127.0.0.1", port, timeout=15
            )
            next_start = time.perf_counter()
            measurement_start = measurement_end = None

            try:
                for number in range(warmup + measured):
                    delay = next_start - time.perf_counter()
                    if delay > 0:
                        time.sleep(delay)

                    start = time.perf_counter()
                    if number == warmup:
                        measurement_start = start

                    status, error, valid = None, None, False
                    try:
                        connection.request("GET", target, headers=headers)
                        response = connection.getresponse()
                        status = response.status
                        body = response.read()
                        finish = time.perf_counter()
                        try:
                            payload = json.loads(body)
                            valid = (
                                status == 200
                                and payload.get("status") == "success"
                                and isinstance(payload.get("data"), list)
                            )
                        except (ValueError, AttributeError):
                            pass
                    except Exception as exception:
                        finish = time.perf_counter()
                        error = type(exception).__name__ + ": " + str(exception)
                        connection.close()
                        connection = http.client.HTTPConnection(
                            "127.0.0.1", port, timeout=15
                        )

                    is_measured = number >= warmup
                    if is_measured:
                        measurement_end = finish

                    records.append({
                        "repeat": repeat,
                        "path": name,
                        "phase": "measured" if is_measured else "warmup",
                        "sequence": number + 1,
                        "latency_ms": (finish - start) * 1000,
                        "http_status": status,
                        "valid_product_response": valid,
                        "transport_error": error
                    })
                    next_start = max(start + 0.1, time.perf_counter())

                    if (number + 1) % 100 == 0:
                        save("requests.json", records)
                        print(f"  {number + 1}/{warmup + measured}", flush=True)
            finally:
                connection.close()

            selected = [
                r for r in records
                if r["repeat"] == repeat and r["path"] == name
                and r["phase"] == "measured"
            ]
            successful = [r for r in selected if r["valid_product_response"]]
            latencies = [r["latency_ms"] for r in successful]
            summary = {
                "repeat": repeat,
                "path": name,
                "attempts": len(selected),
                "valid_responses": len(successful),
                "transport_errors": sum(
                    r["transport_error"] is not None for r in selected
                ),
                "http_status_counts": dict(Counter(
                    str(r["http_status"]) for r in selected
                )),
                "latency_scope": "Valid successful responses only",
                "p50_ms": percentile(latencies, .50) if latencies else None,
                "p95_ms": percentile(latencies, .95) if latencies else None,
                "p99_ms": percentile(latencies, .99) if latencies else None,
                "observed_successful_responses_per_second": (
                    len(successful) / (measurement_end - measurement_start)
                ),
                "resources_before": resource_before,
                "resources_after": resource_snapshot()
            }
            summaries.append(summary)
            save("summary.json", summaries)
            print(
                "  RESULT:", name,
                "| valid:", len(successful), "/", measured,
                "| p50:", round(summary["p50_ms"], 2) if latencies else None,
                "| p95:", round(summary["p95_ms"], 2) if latencies else None,
                "| errors:", summary["transport_errors"],
                flush=True
            )
finally:
    save("requests.json", records)
    save("summary.json", summaries)
    save("checksums.json", {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(folder.iterdir())
        if p.is_file() and p.name != "checksums.json"
    })
    print("\nEvidence folder:", folder, flush=True)

print("Completed runs:", len(summaries), "of 12")
print("Models and gateway configuration unchanged.")
