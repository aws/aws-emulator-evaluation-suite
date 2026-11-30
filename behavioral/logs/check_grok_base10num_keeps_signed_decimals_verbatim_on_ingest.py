"""grok-base10num-keeps-signed-decimals-verbatim-on-ingest."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-base10num-keeps-signed-decimals-verbatim-on-ingest"
GROUP = "transformers"
SERVICES = ["logs"]

_KEYS = ("delta", "ratio", "tally")
_MATCH = " ".join(f"%{{BASE10NUM:{k}}}" for k in _KEYS)
# Sign, a bare leading decimal point and leading zeros are all kept as written.
_EVENTS = ["-0.67 +12.5 .25", "007 -3 1.0"]
_NO_CAPTURE = "Grok pattern was unable to capture any fields"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _records_once_indexed(logs, group: str, start_s: int, want: int) -> list[dict]:
    """Insights rows of @message and the parsed fields, polled until ``want`` events are indexed."""
    deadline = time.monotonic() + 270
    rows: list = []
    attempt = 0
    while True:
        attempt += 1
        query_id = logs.start_query(
            logGroupName=group,
            startTime=start_s,
            endTime=int(time.time()) + 60,
            queryString="fields @message, delta, ratio, tally | limit 20",
        )["queryId"]
        for _ in range(20):
            result = logs.get_query_results(queryId=query_id)
            if result["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert result["status"] == "Complete", f"the Insights query ended {result['status']!r}"
        rows = result.get("results", [])
        if len(rows) >= want or time.monotonic() > deadline:
            break
        # Indexing a fresh group can take a minute or more: back off between queries.
        time.sleep(min(2**attempt, 20))
    assert len(rows) == want, f"Insights indexed {len(rows)} of the {want} events written"
    return [{f["field"]: f["value"] for f in row} for row in rows]


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """BASE10NUM captures signed and fractional numbers as the exact strings ingested, without numeric
    coercion; exponent notation is not a BASE10NUM and is refused by TestTransformer.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-num-")
    stream = ctx.unique_name("sim2real-grok-num-s-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    config = [{"grok": {"match": _MATCH}}]
    expected = {e: dict(zip(_KEYS, e.split(" "))) for e in _EVENTS}
    for event, fields in expected.items():
        tested = logs.test_transformer(transformerConfig=config, logEventMessages=[event])
        parsed = json.loads(tested["transformedLogs"][0]["transformedEventMessage"])
        assert parsed == fields, f"TestTransformer on {event!r} should give {fields!r}, got {parsed!r}"

    got = _refusal(
        lambda: logs.test_transformer(transformerConfig=config, logEventMessages=["1e3 2 3"])
    )
    assert got == ("InvalidParameterException", _NO_CAPTURE), (
        f"exponent notation under BASE10NUM: expected ('InvalidParameterException', "
        f"{_NO_CAPTURE!r}), got {got!r}"
    )

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=config)
    ctx.on_cleanup(
        _teardown(
            lambda: logs.delete_transformer(logGroupIdentifier=group), "ResourceNotFoundException"
        )
    )
    deadline = time.monotonic() + 60
    while not logs.get_transformer(logGroupIdentifier=group).get("transformerConfig"):
        assert time.monotonic() < deadline, "GetTransformer never returned the stored transformer"
        time.sleep(3)

    start_s = int(time.time()) - 300
    now_ms = int(time.time() * 1000)
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": now_ms + i, "message": m} for i, m in enumerate(_EVENTS)],
    )
    assert "rejectedLogEventsInfo" not in put, f"PutLogEvents rejected events: {put!r}"

    records = _records_once_indexed(logs, group, start_s, len(_EVENTS))
    seen = {r.get("@message"): {k: r.get(k) for k in _KEYS} for r in records}
    assert seen == expected, (
        f"each ingested event should carry its numbers verbatim, {expected!r}; got {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
