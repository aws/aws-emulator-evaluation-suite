"""grok-sixth-hostport-refused-five-slot-transformer-parses-events."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'grok-sixth-hostport-refused-five-slot-transformer-parses-events'
GROUP = 'transformation'
SERVICES = ['logs']

HOSTPORT_LIMIT = 5
ENDPOINTS = [
    ("192.0.2.44", "8443"),
    ("relay.example.com", "25"),
    ("198.51.100.23", "3306"),
    ("api.example.net", "8080"),
    ("203.0.113.91", "6514"),
    ("edge.example.org", "9093"),
]


def _grok(slots: int) -> list:
    """A one-processor transformer whose grok match holds ``slots`` HOSTPORT captures."""
    match = " ".join(f"%{{HOSTPORT:ep{i}}}" for i in range(1, slots + 1))
    return [{"grok": {"match": match}}]


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _delete_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _parsed_rows(logs, group: str, fields: list[str], start_s: int, budget_s: float) -> list:
    """Every event an Insights query finds carrying ``ep1`` within ``budget_s``, as field maps.

    Ingested events become searchable after a short delay, so the query is repeated, bounded.
    """
    deadline = time.monotonic() + budget_s
    query = f"fields {', '.join(fields)} | filter ispresent(ep1) | limit 10"
    for attempt in range(6):
        qid = logs.start_query(
            logGroupIdentifiers=[group], startTime=start_s - 300, endTime=start_s + 600,
            queryString=query,
        )["queryId"]
        status, rows = "Scheduled", []
        while time.monotonic() < deadline:
            res = logs.get_query_results(queryId=qid)
            status, rows = res["status"], res["results"]
            if status not in ("Scheduled", "Running"):
                break
            time.sleep(2.0)
        assert status == "Complete", f"the Insights query ended {status!r}"
        if rows:
            return [{c["field"]: c["value"] for c in r if c["field"] != "@ptr"} for r in rows]
        if time.monotonic() >= deadline:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    return []


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A grok match with a sixth HOSTPORT is refused, and the five-slot transformer already put stays
    in force: it parses each ingested event into five host:port fields and a five-entry PORT array.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logs-hostport-")
    stream = "ingest"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _delete_group(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    five = _grok(HOSTPORT_LIMIT)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=five)

    refusal = _refusal(lambda: logs.put_transformer(
        logGroupIdentifier=group, transformerConfig=_grok(HOSTPORT_LIMIT + 1)))
    expected = ("InvalidParameterException",
                f"Pattern 'HOSTPORT' is used more than the allowed limit of {HOSTPORT_LIMIT} times")
    assert refusal == expected, f"a six-slot HOSTPORT transformer was refused with {refusal!r}"

    kept: list = []
    for attempt in range(8):
        kept = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
        if kept == five:
            break
        time.sleep(min(1.0 + attempt, 5.0))
    assert kept == five, f"after the refused update the transformer reads {kept!r}, put {five!r}"

    pairs = ENDPOINTS[:HOSTPORT_LIMIT]
    message = " ".join(f"{host}:{port}" for host, port in pairs)
    slots = [f"ep{i}" for i in range(1, HOSTPORT_LIMIT + 1)]
    # Each HOSTPORT slot also appends its port to one PORT array, one index per slot.
    port_cells = [f"PORT.{i}" for i in range(HOSTPORT_LIMIT + 1)]
    left = ctx.time_left()
    round_s = 60.0 if left is None else max(15.0, min(60.0, (left - 90.0) / 3))
    sent_s = int(time.time())
    rows: list = []
    # A transformer may not apply to an event ingested the instant it is put, so the event is
    # sent again, at most three times, until a parsed copy is searchable.
    for _ in range(3):
        accepted = logs.put_log_events(
            logGroupName=group, logStreamName=stream,
            logEvents=[{"timestamp": int(time.time() * 1000), "message": message}],
        )
        assert "rejectedLogEventsInfo" not in accepted, (
            f"PutLogEvents rejected the event: {accepted['rejectedLogEventsInfo']!r}"
        )
        rows = _parsed_rows(logs, group, slots + port_cells + ["@message"], sent_s, round_s)
        if rows:
            break
    assert rows, f"no ingested event was parsed by the five-slot transformer in {3 * round_s}s"
    # Every parsed copy, a resent or retried one included, must parse the same way.
    assert all(r == rows[0] for r in rows), f"the parsed copies differ: {rows!r}"
    row = rows[0]
    parsed = [row.get(name) for name in slots]
    want = [f"{host}:{port}" for host, port in pairs]
    assert parsed == want, f"the ingested event parsed to {parsed!r}, sent {want!r}; row {row!r}"
    ports = sorted(row[cell] for cell in port_cells if cell in row)
    assert ports == sorted(port for _, port in pairs), (
        f"the PORT array held {ports!r}, the event carried {[p for _, p in pairs]!r}"
    )
    assert row.get("@message") == message, (
        f"the queried @message was {row.get('@message')!r}, sent {message!r}"
    )

    originals: list = []
    for attempt in range(8):
        raw = logs.filter_log_events(logGroupName=group, logStreamNames=[stream])["events"]
        originals = [event["message"] for event in raw]
        if originals:
            break
        time.sleep(min(1.0 + attempt, 5.0))
    assert set(originals) == {message}, f"FilterLogEvents returned {originals!r}, sent {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
