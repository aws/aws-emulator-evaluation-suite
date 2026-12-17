"""insights-isvalidip-judges-address-notations-and-groups-by-verdict."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-isvalidip-judges-address-notations-and-groups-by-verdict"
GROUP = "insights"
SERVICES = ["logs"]

_DONE = {"Complete", "Failed", "Cancelled", "Timeout", "Unknown"}

# (label, value of the src field or None for no field, isValidIp verdict)
_CASES = [
    ("e01-mapped-v4-in-v6", "::ffff:192.0.2.1", "1"),
    ("e02-unspecified-v6", "::", "1"),
    ("e03-unspecified-v4", "0.0.0.0", "1"),
    ("e04-leading-zero-octet", "192.0.2.01", "1"),
    ("e05-uppercase-v6", "2001:DB8::1", "1"),
    ("e06-uncompressed-v6", "2001:db8:0:0:0:0:0:1", "1"),
    ("e07-cidr-suffix", "192.0.2.0/24", "0"),
    ("e08-leading-space", " 192.0.2.1", "0"),
    ("e09-with-port", "192.0.2.1:80", "0"),
    ("e10-v6-zone-id", "fe80::1%eth0", "0"),
    ("e11-empty-string", "", "0"),
    ("e12-number", 12345, "0"),
    ("e13-no-field", None, "0"),
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _complete_rows(logs, group: str, period, text: str, wait_s: float) -> list[dict]:
    qid = logs.start_query(logGroupNames=[group], startTime=period[0], endTime=period[1], queryString=text)["queryId"]
    end = time.monotonic() + wait_s
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] in _DONE:
            break
        assert time.monotonic() < end, f"{text!r} still {res['status']!r} at the end of its wait"
        time.sleep(1)
    assert res["status"] == "Complete", f"{text!r} ended {res['status']!r}"
    return [{f["field"]: f["value"] for f in r if f["field"] != "@ptr"} for r in res["results"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """isValidIp() accepts IPv4-mapped, unspecified, upper-case, full-form and leading-zero addresses
    and rejects a CIDR suffix, a port, a zone id, padding, a number or no field; stats groups by it."""
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lqaddr-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="net")
    base = int(time.time() * 1000) - 75_000
    docs = [{"label": label} if src is None else {"label": label, "src": src} for label, src, _ in _CASES]
    put = logs.put_log_events(
        logGroupName=group, logStreamName="net",
        logEvents=[{"timestamp": base + i * 100, "message": json.dumps(d)} for i, d in enumerate(docs)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"events rejected: {put['rejectedLogEventsInfo']!r}"

    now = int(time.time())
    period = (now - 1800, now + 180)
    left = ctx.time_left()
    wait_s = 120.0 if left is None else max(20.0, min(120.0, left - 60.0))

    per_event = "fields label, isValidIp(src) as ok | sort label asc"
    want = [{"label": label, "ok": verdict} for label, _, verdict in _CASES]
    end = time.monotonic() + wait_s
    rows = _complete_rows(logs, group, period, per_event, wait_s)
    while len(rows) < len(want) and time.monotonic() < end:
        time.sleep(2)  # a written event is visible to queries after a short delay; re-run until all are
        rows = _complete_rows(logs, group, period, per_event, wait_s)
    assert rows == want, f"{per_event!r} returned {rows!r}; expected {want!r}"

    by_verdict = "stats count() as hits by isValidIp(src) as ok | sort ok asc"
    counts = {"0": 0, "1": 0}
    for _, _, verdict in _CASES:
        counts[verdict] += 1
    want_counts = [{"ok": "0", "hits": str(counts["0"])}, {"ok": "1", "hits": str(counts["1"])}]
    rows = _complete_rows(logs, group, period, by_verdict, wait_s)
    assert rows == want_counts, f"{by_verdict!r} returned {rows!r}; expected {want_counts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
