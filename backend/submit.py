import sys
import time
from pathlib import Path


def collect_scan_jobs(directory: Path) -> list[tuple[str, dict[str, object]]]:
    from parsers.dispatcher import dispatch_directory
    from backend.adapters import scan_payload

    jobs = []
    for result in dispatch_directory(directory):
        payload = scan_payload(result)
        if payload is None:
            print(
                f"{result.source} kind={result.kind or 'unknown'} skipped: no url",
                file=sys.stderr,
            )
            continue
        jobs.append((result.source, payload))
    return jobs


def submit_jobs(
    jobs: list[tuple[str, dict[str, object]]], base_url: str = "http://localhost:8000"
) -> int:
    from backend.adapters import scan_via_api

    sent = 0
    for source, payload in jobs:
        started = time.perf_counter()
        response = scan_via_api(payload, base_url)
        elapsed_ms = (time.perf_counter() - started) * 1000
        print(
            f"{source} -> {response['status']} time_ms={elapsed_ms:.1f}",
            file=sys.stderr,
        )
        sent += 1
    return sent


if __name__ == "__main__":
    import json

    if len(sys.argv) < 2:
        print(
            "usage: python -m backend.submit <DIR> [--api URL] [--dry]",
            file=sys.stderr,
        )
        sys.exit(2)

    directory = Path(sys.argv[1])
    base_url = "http://localhost:8000"
    dry = False
    if "--api" in sys.argv:
        base_url = sys.argv[sys.argv.index("--api") + 1]
    dry = "--dry" in sys.argv

    jobs = collect_scan_jobs(directory)
    if dry:
        for source, payload in jobs:
            print(json.dumps({"source": source, **payload}, ensure_ascii=False))
        sys.exit(0)

    sent = submit_jobs(jobs, base_url)
    print(f"submitted {sent} objects -> {base_url}/scan", file=sys.stderr)
