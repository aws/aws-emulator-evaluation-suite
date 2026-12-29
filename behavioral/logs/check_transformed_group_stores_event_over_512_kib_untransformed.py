"""transformed-group-stores-event-over-512-kib-untransformed."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transformed-group-stores-event-over-512-kib-untransformed"
GROUP = "transformers"
SERVICES = ["logs"]

_EVENT_LIMIT = 512 * 1024
_STAMP = "through-pipeline"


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


def _message(tag: str, size: int) -> str:
    bare = json.dumps({"tag": tag, "pad": ""})
    return json.dumps({"tag": tag, "pad": "z" * (size - len(bare))})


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
    """A log group with a transformer stores an event over 512 KiB as sent but untransformed,
    while an event below 512 KiB in the same batch is transformed.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Create.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-xf-big-")
    stream = "large-events"
    small_tag = ctx.unique_name("small")
    big_tag = ctx.unique_name("big")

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
    small = _message(small_tag, 4096)
    big = _message(big_tag, _EVENT_LIMIT + 65_536)
    resp = logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[
            {"timestamp": base_ms, "message": small},
            {"timestamp": base_ms + 1, "message": big},
        ],
    )
    assert "rejectedLogEventsInfo" not in resp, f"PutLogEvents rejected events: {resp!r}"

    deadline = time.monotonic() + 120
    while True:
        events = _stored(logs, group, stream)
        if len(events) >= 2:
            break
        assert time.monotonic() < deadline, f"only {len(events)} event(s) stored"
        time.sleep(2)
    digests = sorted(hashlib.sha256(e["message"].encode("utf-8")).hexdigest() for e in events)
    sent = sorted(hashlib.sha256(m.encode("utf-8")).hexdigest() for m in (small, big))
    assert digests == sent, f"stored event sizes {[len(e['message']) for e in events]!r}"

    query = f"fields stage, strlen(@message) as n | filter @message like /{small_tag}|{big_tag}/"
    rows: list = []
    pause = 2.0
    deadline = time.monotonic() + 240
    while True:
        rows = _query_rows(logs, group, query, since_s)
        if len(rows) >= 2:
            break
        assert time.monotonic() < deadline, f"Insights returned {len(rows)} row(s): {rows!r}"
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    seen = sorted(((r.get("n"), r.get("stage")) for r in rows), key=repr)
    expected = sorted([(str(len(small)), _STAMP), (str(len(big)), None)], key=repr)
    assert seen == expected, (
        f"(length, added key) per event were {seen!r}; expected only the small event transformed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
