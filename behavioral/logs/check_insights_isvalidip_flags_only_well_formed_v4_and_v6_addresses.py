"""insights-isvalidip-flags-only-well-formed-v4-and-v6-addresses."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insights-isvalidip-flags-only-well-formed-v4-and-v6-addresses"
GROUP = "insights-grammar"
SERVICES = ["logs"]

# Each event's id names whether its address is well formed (v4/v6) or broken in one way.
_EVENTS = [
    ("v4-plain", "198.51.100.7"),
    ("v6-compressed", "2001:db8::42"),
    ("bad-octet-256", "203.0.113.256"),
    ("bad-three-octets", "198.51.100"),
    ("bad-hostname", "host.example"),
    ("bad-v6-hex", "2001:db8::g1"),
]
_VALID = {"v4-plain", "v6-compressed"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _query_rows(logs, group: str, start_s: int, end_s: int, text: str, deadline: float) -> list:
    """Run one Insights query to Complete and return its rows as field->value dicts."""
    qid = logs.start_query(logGroupNames=[group], startTime=start_s, endTime=end_s,
                           queryString=text)["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        status = res["status"]
        if status == "Complete":
            return [{c["field"]: c["value"] for c in row} for row in res["results"]]
        assert status in ("Scheduled", "Running"), f"query {text!r} ended in status {status!r}"
        assert time.monotonic() < deadline, f"query {text!r} still {status!r} at the deadline"
        time.sleep(1)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """isValidIp() is 1 for a well-formed IPv4 or IPv6 address and 0 for a bad octet, a short
    address, a hostname or bad hex; isValidIpV4/V6 each accept only their own family.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-operations-functions.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-insights-validip-")
    stream = "addresses"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now_ms = int(time.time() * 1000)
    base = now_ms - 10 * 60_000
    events = [{"timestamp": base + i * 1000, "message": json.dumps({"id": eid, "addr": addr})}
              for i, (eid, addr) in enumerate(_EVENTS)]
    put = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)
    assert not put.get("rejectedLogEventsInfo"), f"events were rejected: {put['rejectedLogEventsInfo']!r}"

    start_s, end_s = base // 1000 - 60, now_ms // 1000 + 60
    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)

    # Insights indexes ingested events asynchronously: poll until every event has its row.
    text = "fields id, isValidIp(addr) as any, isValidIpV4(addr) as v4, isValidIpV6(addr) as v6"
    flags: dict = {}
    for attempt in range(10):
        rows = _query_rows(logs, group, start_s, end_s, text, deadline)
        flags = {r.get("id"): (r.get("any"), r.get("v4"), r.get("v6")) for r in rows}
        if len(flags) == len(_EVENTS) or time.monotonic() > deadline:
            break
        time.sleep(min(2 ** attempt, 10))
    assert set(flags) == {eid for eid, _ in _EVENTS}, f"only {sorted(flags)!r} became queryable"

    want_any = {eid: ("1" if eid in _VALID else "0") for eid, _ in _EVENTS}
    got_any = {eid: f[0] for eid, f in flags.items()}
    assert got_any == want_any, f"isValidIp(addr) per event was {got_any!r}, expected {want_any!r}"

    # The family-specific neighbours accept only their own family of the two valid addresses.
    want_v4 = {eid: ("1" if eid == "v4-plain" else "0") for eid, _ in _EVENTS}
    got_v4 = {eid: f[1] for eid, f in flags.items()}
    assert got_v4 == want_v4, f"isValidIpV4(addr) per event was {got_v4!r}, expected {want_v4!r}"
    want_v6 = {eid: ("1" if eid == "v6-compressed" else "0") for eid, _ in _EVENTS}
    got_v6 = {eid: f[2] for eid, f in flags.items()}
    assert got_v6 == want_v6, f"isValidIpV6(addr) per event was {got_v6!r}, expected {want_v6!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
