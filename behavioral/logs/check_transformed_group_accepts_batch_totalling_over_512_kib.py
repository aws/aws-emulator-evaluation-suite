"""transformed-group-accepts-batch-totalling-over-512-kib."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transformed-group-accepts-batch-totalling-over-512-kib"
GROUP = "transformers"
SERVICES = ["logs"]

# A transformer handles events below 512 KiB each; the batch as a whole is bounded only by the
# ordinary PutLogEvents cap (message bytes plus 26 bytes per event).
_EVENT_LIMIT = 512 * 1024
_PER_EVENT = 26
_PAD = 190_000
_EVENTS = 3
_STAMP = "ingest-transformed"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stored(logs, group: str, stream: str) -> list:
    """Every event GetLogEvents holds for ``stream``, oldest first."""
    out, token = [], None
    while True:
        kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kwargs["nextToken"] = token
        page = logs.get_log_events(**kwargs)
        out.extend(page["events"])
        if page.get("nextForwardToken") == token:
            return out
        token = page["nextForwardToken"]


def _query_rows(logs, group: str, query: str, since_s: int) -> list:
    """Rows of one completed Insights query, each a field -> value dict."""
    query_id = logs.start_query(
        logGroupName=group, startTime=since_s, endTime=int(time.time()) + 300, queryString=query
    )["queryId"]
    assert isinstance(query_id, str) and re.fullmatch(r"[a-f0-9-]{1,256}", query_id), (
        f"StartQuery returned a queryId that is not 1-256 hex or dash characters "
        f"({type(query_id).__name__}, length {len(str(query_id))})"
    )
    for _ in range(20):
        page = logs.get_query_results(queryId=query_id)
        if page["status"] in ("Complete", "Failed", "Cancelled", "Timeout", "Unknown"):
            assert page["status"] == "Complete", f"Insights query ended {page['status']!r}"
            return [{f["field"]: f["value"] for f in row} for row in page["results"]]
        time.sleep(2)
    raise AssertionError(f"Insights query {query!r} did not complete")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A log group with a transformer accepts one PutLogEvents batch totalling over 512 KiB when
    each event is below 512 KiB, stores every event and applies the transformer to each.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Create.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-xf-bulk-")
    stream = "bulk-batch"
    marker = ctx.unique_name("bulk")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    config = [
        {"parseJSON": {}},
        {"addKeys": {"entries": [{"key": "stage", "value": _STAMP, "overwriteIfExists": False}]}},
    ]
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=config)
    held = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert held == config, f"GetTransformer returned {held!r}, expected {config!r}"

    base_ms = int(time.time() * 1000)
    since_s = base_ms // 1000 - 300
    messages = [
        json.dumps({"tag": marker, "seq": n, "pad": chr(ord("a") + n) * _PAD})
        for n in range(_EVENTS)
    ]
    sizes = [len(m.encode("utf-8")) for m in messages]
    total = sum(sizes) + _PER_EVENT * _EVENTS
    assert all(s + _PER_EVENT < _EVENT_LIMIT for s in sizes), f"an event reaches 512 KiB: {sizes!r}"
    assert total > _EVENT_LIMIT, f"the batch totals {total} bytes, not over {_EVENT_LIMIT}"

    resp = logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base_ms + n, "message": m} for n, m in enumerate(messages)],
    )
    assert "rejectedLogEventsInfo" not in resp, f"events of the batch were rejected: {resp!r}"

    want = sorted(hashlib.sha256(m.encode("utf-8")).hexdigest() for m in messages)
    deadline = time.monotonic() + 120
    while True:
        events = _stored(logs, group, stream)
        if len(events) >= _EVENTS:
            break
        assert time.monotonic() < deadline, f"only {len(events)} event(s) stored: {events!r}"
        time.sleep(2)
    got = sorted(hashlib.sha256(e["message"].encode("utf-8")).hexdigest() for e in events)
    assert got == want, (
        f"stored {len(events)} event(s) of sizes {[len(e['message']) for e in events]!r}, "
        f"sent sizes {sizes!r}"
    )

    query = (
        f'fields seq, stage, strlen(pad) as padlen | filter tag = "{marker}" | sort seq asc'
    )
    rows: list = []
    pause = 2.0
    deadline = time.monotonic() + 240
    while len(rows) < _EVENTS:
        rows = _query_rows(logs, group, query, since_s)
        if len(rows) >= _EVENTS:
            break
        assert time.monotonic() < deadline, f"Insights returned {len(rows)} row(s): {rows!r}"
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    seen = [(r.get("seq"), r.get("stage"), r.get("padlen")) for r in rows]
    expected = [(str(n), _STAMP, str(_PAD)) for n in range(_EVENTS)]
    assert seen == expected, f"transformed fields per event were {seen!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
