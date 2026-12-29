"""transformed-group-batch-one-byte-over-cap-rejected."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transformed-group-batch-one-byte-over-cap-rejected"
GROUP = "transformers"
SERVICES = ["logs"]

# PutLogEvents sizes a batch as its UTF-8 message bytes plus 26 bytes per event; a transformer
# on the group bounds each event below 512 KiB but leaves this batch cap as it is.
_BATCH_CAP = 1_048_576
_PER_EVENT = 26
_EVENT_LIMIT = 512 * 1024
_EVENTS = 3
_STAMP = "parsed-on-ingest"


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


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _batch(tag: str, total: int, base_ms: int) -> list:
    """``_EVENTS`` JSON events whose batch size is exactly ``total`` bytes."""
    share, extra = divmod(total - _PER_EVENT * _EVENTS, _EVENTS)
    events = []
    for n in range(_EVENTS):
        size = share + (1 if n < extra else 0)
        bare = json.dumps({"tag": tag, "seq": n, "pad": ""})
        message = json.dumps({"tag": tag, "seq": n, "pad": "q" * (size - len(bare))})
        events.append({"timestamp": base_ms + n, "message": message})
    return events


def _size(events: list) -> int:
    return sum(len(e["message"].encode("utf-8")) + _PER_EVENT for e in events)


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


def _digests(events: list) -> list:
    return sorted(hashlib.sha256(e["message"].encode("utf-8")).hexdigest() for e in events)


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """On a log group with a transformer, a batch of sub-512 KiB events one byte over 1,048,576
    bytes is refused whole with InvalidParameterException; the batch at the cap is stored and
    transformed.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-xf-cap-")
    stream = "cap-batches"
    over_tag = ctx.unique_name("over")
    fit_tag = ctx.unique_name("fit")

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
    over = _batch(over_tag, _BATCH_CAP + 1, base_ms)
    assert _size(over) == _BATCH_CAP + 1, f"the refused batch sizes to {_size(over)}"
    largest = max(len(e["message"].encode("utf-8")) + _PER_EVENT for e in over)
    assert largest < _EVENT_LIMIT, f"an event of the batch is {largest} bytes, not below 512 KiB"

    got = _refusal(
        lambda: logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=over)
    )
    assert got == (
        "InvalidParameterException",
        f"Upload too large: {_BATCH_CAP + 1} bytes exceeds limit of {_BATCH_CAP}",
    ), f"the over-cap batch was refused with {got!r}"

    fits = _batch(fit_tag, _BATCH_CAP, base_ms + 10)
    assert _size(fits) == _BATCH_CAP, f"the neighbour batch sizes to {_size(fits)}"
    resp = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=fits)
    assert "rejectedLogEventsInfo" not in resp, f"events of the at-cap batch were rejected: {resp!r}"

    deadline = time.monotonic() + 120
    while True:
        stored = _stored(logs, group, stream)
        if len(stored) >= _EVENTS:
            break
        assert time.monotonic() < deadline, f"only {len(stored)} event(s) stored"
        time.sleep(2)
    assert _digests(stored) == _digests(fits), (
        f"the stream holds {len(stored)} event(s) of sizes {[len(e['message']) for e in stored]!r};"
        f" expected only the {_EVENTS} at-cap events"
    )
    assert not any(over_tag in e["message"] for e in stored), "an event of the refused batch was stored"

    query = f'fields seq, stage | filter tag = "{fit_tag}" | sort seq asc'
    rows: list = []
    pause = 2.0
    deadline = time.monotonic() + 240
    while True:
        rows = _query_rows(logs, group, query, since_s)
        if len(rows) >= _EVENTS:
            break
        assert time.monotonic() < deadline, f"Insights returned {len(rows)} row(s): {rows!r}"
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    seen = [(r.get("seq"), r.get("stage")) for r in rows]
    expected = [(str(n), _STAMP) for n in range(_EVENTS)]
    assert seen == expected, f"transformed fields of the at-cap events were {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
