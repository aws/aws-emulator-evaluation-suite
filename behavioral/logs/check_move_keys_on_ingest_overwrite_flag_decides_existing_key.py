"""move-keys-on-ingest-overwrite-flag-decides-existing-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "move-keys-on-ingest-overwrite-flag-decides-existing-key"
GROUP = "transformers"
SERVICES = ["logs"]

_STREAM = "ingest"
# Each entry moves its source key into the target object; only the second may replace a key there.
_CONFIG = [
    {"parseJSON": {}},
    {"moveKeys": {"entries": [
        {"source": "region", "target": "site", "overwriteIfExists": False},
        {"source": "level", "target": "meta", "overwriteIfExists": True},
    ]}},
]


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _event(marker: str) -> dict:
    return {"marker": marker, "site": {"region": "kept"}, "region": "incoming",
            "meta": {"level": "stale"}, "level": "fresh"}


def _query_rows(logs, group: str, start_s: int, end_s: int, deadline: float) -> list[dict]:
    """One Logs Insights query over ``group``; each row as a field -> value dict."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=start_s, endTime=end_s,
        queryString="fields @message, marker, site.region, region, meta.level, level",
    )["queryId"]
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] == "Complete":
            return [{c["field"]: c["value"] for c in row} for row in res["results"]]
        assert res["status"] in ("Scheduled", "Running"), f"query ended {res['status']!r}"
        assert time.monotonic() < deadline, f"query still {res['status']!r} at the deadline"
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On ingest a moveKeys entry with overwriteIfExists false leaves an existing key in the target and
    its source in place, while one with overwriteIfExists true replaces the key and removes the source.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-logsmk-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=_STREAM)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=_CONFIG)
    ctx.on_cleanup(_teardown(lambda: logs.delete_transformer(logGroupIdentifier=group),
                             "ResourceNotFoundException"))
    stored = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert stored[1]["moveKeys"]["entries"][0]["overwriteIfExists"] is False, (
        f"GetTransformer returned {stored!r}"
    )

    deadline = time.monotonic() + max(30.0, _time_left(ctx) - 60.0)
    written: list[str] = []
    transformed = None
    # A transformer applies to events ingested after it takes effect: write a fresh event, wait for
    # it to reach Logs Insights, and write another only if that one arrived untransformed.
    while transformed is None and time.monotonic() < deadline:
        now_ms = int(time.time() * 1000)
        message = json.dumps(_event(f"round-{len(written) + 1}"))
        resp = logs.put_log_events(logGroupName=group, logStreamName=_STREAM,
                                   logEvents=[{"timestamp": now_ms, "message": message}])
        assert not resp.get("rejectedLogEventsInfo"), f"PutLogEvents rejected the event: {resp!r}"
        written.append(message)
        wait_s = 2.0
        while time.monotonic() < deadline:
            rows = _query_rows(logs, group, now_ms // 1000 - 600, now_ms // 1000 + 600, deadline)
            mine = [r for r in rows if r.get("@message") == message]
            if mine:
                # An event ingested before the transform applies has no parsed fields, or keeps
                # `meta.level` stale and `level` in place.
                row = mine[0]
                untouched = "marker" not in row or (row.get("meta.level") == "stale" and "level" in row)
                transformed = None if untouched else row
                break
            time.sleep(wait_s)
            wait_s = min(wait_s * 1.5, 8.0)
    assert transformed is not None, (
        f"no ingested event reached Logs Insights transformed; raw events written: {written!r}"
    )

    assert transformed.get("site.region") == "kept", (
        f"overwriteIfExists false replaced the target's existing key: {transformed!r}"
    )
    assert transformed.get("region") == "incoming", (
        f"a move that did not happen must leave its source key in place: {transformed!r}"
    )
    assert transformed.get("meta.level") == "fresh", (
        f"overwriteIfExists true did not replace the target's existing key: {transformed!r}"
    )
    assert "level" not in transformed, (
        f"a completed move must remove its source key: {transformed!r}"
    )

    raw = logs.get_log_events(logGroupName=group, logStreamName=_STREAM,
                              startFromHead=True)["events"]
    assert [e["message"] for e in raw] == written, (
        f"GetLogEvents must return the events as written; got {[e['message'] for e in raw]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
