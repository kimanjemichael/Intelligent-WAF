import json
import time
import math
import hashlib
import http.client
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

root = Path.cwd()
stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
folder = root / "reports" / f"latency_pilot_{stamp}"
folder.mkdir(parents=True, exist_ok=False)

paths = [
    ("direct_juice_shop", 3000),
    ("crs_detection_only", 18080),
    ("original_gateway_plus_crs", 18082),
    ("experimental_gateway_plus_crs", 18083)
]
warmup = 10
measured = 50
interval = 0.2
target = "/rest/products/search?q=apple"

# Keep the Host value identical to avoid numeric-IP CRS alerts.
headers = {
    "Host": "localhost:18080",
    "User-Agent": "waf-latency-pilot/1",
    "Accept": "*/*"
}

def save(name, value):
    (folder / name).write_text(
        json.dumps(value, indent=2) + "\n", encoding="utf-8"
    )

save("plan.json", {
    "purpose": "Sequential rate-capped latency pilot",
    "full_protocol_execution": False,
    "paths": [{"name": name, "port": port} for name, port in paths],
    "request_target": target,
    "headers": headers,
    "warmup_per_path": warmup,
    "measured_per_path": measured,
    "concurrency": 1,
    "maximum_request_start_rate_per_second": 5,
    "connection_policy": "Reuse one HTTP connection per path; reconnect after errors",
    "limitations": [
        "Fixed path order; order effects possible",
        "One run and small sample",
        "Shared laptop resource contention",
        "Does not estimate maximum throughput",
        "Gateway measurements include downstream CRS and application"
    ]
})

def percentile(values, p):
    values = sorted(values)
    position = (len(values) - 1) * p
    lower = math.floor(position)
    upper = math.ceil(position)
    return values[lower] + (
        values[upper] - values[lower]
    ) * (position - lower)

records = []
summaries = []

for name, port in paths:
    print(f"Starting {name}: {warmup} warm-up + {measured} measured", flush=True)
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    next_start = time.perf_counter()
    measured_start = None
    measured_finish = None

    try:
        for number in range(warmup + measured):
            delay = next_start - time.perf_counter()
            if delay > 0:
                time.sleep(delay)

            start = time.perf_counter()
            if number == warmup:
                measured_start = start

            status = None
            error = None
            response_ok = False
            try:
                connection.request("GET", target, headers=headers)
                response = connection.getresponse()
                status = response.status
                body = response.read()
                finish = time.perf_counter()
                try:
                    document = json.loads(body)
                    response_ok = (
                        status == 200
                        and document.get("status") == "success"
                        and isinstance(document.get("data"), list)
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
                measured_finish = finish

            records.append({
                "path": name,
                "phase": "measured" if is_measured else "warmup",
                "sequence": number + 1,
                "latency_ms": (finish - start) * 1000,
                "http_status": status,
                "valid_product_response": response_ok,
                "transport_error": error
            })
            next_start = max(start + interval, time.perf_counter())

            if (number + 1) % 10 == 0:
                save("requests.json", records)

    finally:
        connection.close()
        save("requests.json", records)

    selected = [
        r for r in records
        if r["path"] == name and r["phase"] == "measured"
    ]
    successful = [r for r in selected if r["valid_product_response"]]
    latencies = [r["latency_ms"] for r in successful]
    elapsed = measured_finish - measured_start

    summary = {
        "path": name,
        "measured_attempts": len(selected),
        "valid_responses": len(successful),
        "transport_errors": sum(r["transport_error"] is not None for r in selected),
        "http_status_counts": dict(Counter(str(r["http_status"]) for r in selected)),
        "p50_ms": percentile(latencies, 0.50) if latencies else None,
        "p95_ms": percentile(latencies, 0.95) if latencies else None,
        "p99_ms": percentile(latencies, 0.99) if latencies else None,
        "successful_responses_per_second_observed": len(successful) / elapsed,
        "elapsed_seconds": elapsed
    }
    summaries.append(summary)
    save("summary.json", summaries)
    print(
        name, "| valid:", len(successful), "/", len(selected),
        "| p50:", round(summary["p50_ms"], 2) if latencies else None,
        "| p95:", round(summary["p95_ms"], 2) if latencies else None,
        "| errors:", summary["transport_errors"],
        flush=True
    )

fingerprints = {
    p.name: hashlib.sha256(p.read_bytes()).hexdigest()
    for p in sorted(folder.iterdir()) if p.is_file()
}
save("checksums.json", fingerprints)
print("\nSaved:", folder)
print("Pilot complete. Models and gateway configuration unchanged.")
