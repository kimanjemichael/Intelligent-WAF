import json
import time
import math
import hashlib
import shutil
import http.client
from pathlib import Path
from datetime import datetime, timezone

root = Path.cwd()
stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
folder = root / "reports" / f"final_layered_latency_{stamp}"
folder.mkdir(parents=True, exist_ok=False)
shutil.copyfile(Path(__file__), folder / "benchmark.py")

configuration = root / "compose.layered.json"
assert hashlib.sha256(configuration.read_bytes()).hexdigest() == (
    "e69c81666f382f5d70fb131a2dc8baf4d9759705544c4375e8d312e45ee829df"
), "Layered configuration changed."

headers = {
    "Host": "localhost:18080",
    "User-Agent": "waf-final-layered-benchmark/1",
    "Accept": "*/*"
}
orders = [
    [("crs_enforcement", 18081), ("layered_gateway", 18084)],
    [("layered_gateway", 18084), ("crs_enforcement", 18081)],
    [("crs_enforcement", 18081), ("layered_gateway", 18084)]
]
records, summaries = [], []

def save(name, value):
    with (folder / name).open("w", encoding="utf-8", newline="\n") as target:
        json.dump(value, target, indent=2)
        target.write("\n")

def percentile(values, fraction):
    values = sorted(values)
    position = (len(values) - 1) * fraction
    low, high = math.floor(position), math.ceil(position)
    return values[low] + (values[high] - values[low]) * (position - low)

save("plan.json", {
    "purpose": "Limited final layered-configuration latency check",
    "warmup_per_run": 20,
    "measured_per_run": 200,
    "repeats": 3,
    "concurrency": 1,
    "request_start_rate_cap": 10,
    "request_target": "/rest/products/search?q=apple",
    "headers": headers,
    "orders": [[name for name, _ in order] for order in orders],
    "configuration_sha256": hashlib.sha256(configuration.read_bytes()).hexdigest(),
    "limitations": [
        "Small, rate-capped, single-endpoint workload",
        "Not a maximum-throughput test",
        "Three repeats do not fully balance execution order",
        "Percentiles describe valid responses only; failures reported separately",
        "Does not replace the earlier concurrency benchmark"
    ]
})

try:
    for repeat, order in enumerate(orders, 1):
        for name, port in order:
            print(f"Repeat {repeat}/3: {name}", flush=True)
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            next_start = time.perf_counter()
            first_start = last_finish = None

            try:
                for number in range(220):
                    delay = next_start - time.perf_counter()
                    if delay > 0:
                        time.sleep(delay)
                    start = time.perf_counter()
                    measured = number >= 20
                    if number == 20:
                        first_start = start

                    status, error, valid = None, None, False
                    try:
                        connection.request(
                            "GET", "/rest/products/search?q=apple",
                            headers=headers
                        )
                        response = connection.getresponse()
                        status = response.status
                        body = response.read()
                        finish = time.perf_counter()
                        try:
                            document = json.loads(body)
                            valid = (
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

                    if measured:
                        last_finish = finish
                    records.append({
                        "repeat": repeat,
                        "path": name,
                        "phase": "measured" if measured else "warmup",
                        "latency_ms": (finish - start) * 1000,
                        "http_status": status,
                        "valid_response": valid,
                        "transport_error": error
                    })
                    next_start = max(start + 0.1, time.perf_counter())
                    if (number + 1) % 50 == 0:
                        save("requests.json", records)
                        print(f"  {number + 1}/220", flush=True)
            finally:
                connection.close()

            selected = [
                r for r in records
                if r["repeat"] == repeat and r["path"] == name
                and r["phase"] == "measured"
            ]
            successful = [r for r in selected if r["valid_response"]]
            latencies = [r["latency_ms"] for r in successful]
            summary = {
                "repeat": repeat,
                "path": name,
                "attempts": len(selected),
                "valid_responses": len(successful),
                "transport_errors": sum(
                    r["transport_error"] is not None for r in selected
                ),
                "invalid_responses": len(selected) - len(successful),
                "p50_ms": percentile(latencies, .50) if latencies else None,
                "p95_ms": percentile(latencies, .95) if latencies else None,
                "observed_successful_responses_per_second": (
                    len(successful) / (last_finish - first_start)
                )
            }
            summaries.append(summary)
            save("summary.json", summaries)
            print(
                "RESULT:", name,
                "| valid:", len(successful), "/ 200",
                "| p50:", round(summary["p50_ms"], 2) if latencies else None,
                "| p95:", round(summary["p95_ms"], 2) if latencies else None,
                "| transport errors:", summary["transport_errors"],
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
    print("Evidence folder:", folder, flush=True)

print("Completed runs:", len(summaries), "of 6")
print("No model or policy changes.")
