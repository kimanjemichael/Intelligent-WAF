import argparse
import json
import time
import math
import threading
import hashlib
import shutil
import http.client
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED

parser = argparse.ArgumentParser()
parser.add_argument("--concurrency", type=int, choices=[2, 4], required=True)
args = parser.parse_args()

root = Path.cwd()
stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
folder = root / "reports" / f"latency_repeated_c{args.concurrency}_{stamp}"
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
records, summaries = [], []

def save(name, value):
    (folder / name).write_text(
        json.dumps(value, indent=2) + "\n", encoding="utf-8"
    )

def percentile(values, p):
    values = sorted(values)
    position = (len(values) - 1) * p
    lo, hi = math.floor(position), math.ceil(position)
    return values[lo] + (values[hi] - values[lo]) * (position - lo)

orders = [paths, paths[1:] + paths[:1], paths[2:] + paths[:2]]
save("plan.json", {
    "concurrency_limit": args.concurrency,
    "total_request_start_rate_cap": 10,
    "warmup_per_run": 100,
    "measured_per_run": 1000,
    "orders": [[name for name, _ in order] for order in orders],
    "request_target": target,
    "headers": headers,
    "connection_policy": "One reusable connection per worker per run",
    "latency_scope": "Request start to complete body; excludes rate-limit waiting",
    "limitations": [
        "Concurrency is a maximum, not guaranteed simultaneous activity",
        "Single endpoint and capped workload; not maximum throughput",
        "Three rotations do not fully balance all path positions",
        "Shared laptop contention and order effects remain possible"
    ]
})

try:
    for repeat, order in enumerate(orders, 1):
        for name, port in order:
            print(f"\nRepeat {repeat}/3: {name}, concurrency {args.concurrency}", flush=True)
            local = threading.local()
            limiter = threading.Lock()
            connection_lock = threading.Lock()
            connections = []
            next_start = [time.perf_counter()]

            def request(sequence, phase):
                if not hasattr(local, "connection"):
                    local.connection = http.client.HTTPConnection(
                        "127.0.0.1", port, timeout=15
                    )
                    with connection_lock:
                        connections.append(local.connection)

                # Shared limiter across every worker.
                with limiter:
                    delay = next_start[0] - time.perf_counter()
                    if delay > 0:
                        time.sleep(delay)
                    start = time.perf_counter()
                    next_start[0] = start + 0.1

                status, error, valid = None, None, False
                try:
                    local.connection.request("GET", target, headers=headers)
                    response = local.connection.getresponse()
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
                    local.connection.close()
                    # HTTPConnection can reconnect on its next request.

                return {
                    "repeat": repeat,
                    "path": name,
                    "concurrency": args.concurrency,
                    "phase": phase,
                    "sequence": sequence,
                    "start_monotonic": start,
                    "finish_monotonic": finish,
                    "latency_ms": (finish - start) * 1000,
                    "http_status": status,
                    "valid_product_response": valid,
                    "transport_error": error
                }

            def phase_run(executor, count, phase):
                pending = set()
                submitted = completed = 0
                while submitted < count or pending:
                    while submitted < count and len(pending) < args.concurrency:
                        submitted += 1
                        pending.add(executor.submit(request, submitted, phase))
                    done, pending = wait(pending, return_when=FIRST_COMPLETED)
                    for future in done:
                        records.append(future.result())
                        completed += 1
                    if completed // 100 != (completed - len(done)) // 100:
                        save("requests.json", records)
                        print(f"  {phase}: {completed}/{count}", flush=True)

            try:
                with ThreadPoolExecutor(max_workers=args.concurrency) as executor:
                    phase_run(executor, 100, "warmup")
                    phase_run(executor, 1000, "measured")
            finally:
                for connection in connections:
                    connection.close()

            selected = [
                r for r in records
                if r["repeat"] == repeat and r["path"] == name
                and r["phase"] == "measured"
            ]
            successful = [r for r in selected if r["valid_product_response"]]
            latencies = [r["latency_ms"] for r in successful]
            elapsed = (
                max(r["finish_monotonic"] for r in selected)
                - min(r["start_monotonic"] for r in selected)
            )
            summary = {
                "repeat": repeat,
                "path": name,
                "concurrency": args.concurrency,
                "attempts": len(selected),
                "valid_responses": len(successful),
                "transport_errors": sum(
                    r["transport_error"] is not None for r in selected
                ),
                "http_status_counts": dict(Counter(
                    str(r["http_status"]) for r in selected
                )),
                "p50_ms": percentile(latencies, .50) if latencies else None,
                "p95_ms": percentile(latencies, .95) if latencies else None,
                "p99_ms": percentile(latencies, .99) if latencies else None,
                "observed_successful_responses_per_second": len(successful) / elapsed
            }
            summaries.append(summary)
            save("summary.json", summaries)
            print(
                "  RESULT:", name,
                "| valid:", len(successful), "/ 1000",
                "| p50:", round(summary["p50_ms"], 2) if latencies else None,
                "| p95:", round(summary["p95_ms"], 2) if latencies else None,
                "| p99:", round(summary["p99_ms"], 2) if latencies else None,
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
