"""grok-iporhost-parses-ipv6-and-host-names-on-ingest."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-iporhost-parses-ipv6-and-host-names-on-ingest"
GROUP = "transformers"
SERVICES = ["logs"]

_MATCH = "%{IPORHOST:client} %{IPORHOST:upstream}"
_EVENTS = [
    "2001:db8:3333:4444:5555:6666:7777:8888 api.example.com",
    "198.51.100.23 cache-7.internal.example.org",
]
_OVER_MESSAGE = "Pattern 'IPORHOST' is used more than the allowed limit of 5 times"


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


def _ingested_records(logs, group: str, start_s: int, want: int) -> list[dict]:
    """The group's events as Insights rows of @message and the parsed fields, once ``want`` are indexed."""
    deadline = time.monotonic() + 270
    rows: list = []
    attempt = 0
    while True:
        attempt += 1
        query_id = logs.start_query(
            logGroupName=group,
            startTime=start_s,
            endTime=int(time.time()) + 60,
            queryString="fields @message, client, upstream | limit 20",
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
    """A grok transformer with IPORHOST splits ingested events into an IPv6, IPv4 or host-name field
    each, as TestTransformer predicts, while the stored message keeps the raw text.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-iph-")
    stream = ctx.unique_name("sim2real-grok-iph-s-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    six = [{"grok": {"match": " ".join(f"%{{IPORHOST:h{i}}}" for i in range(6))}}]
    got = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=six))
    assert got == ("InvalidParameterException", _OVER_MESSAGE), (
        f"PutTransformer with six IPORHOST uses: expected ('InvalidParameterException', "
        f"{_OVER_MESSAGE!r}), got {got!r}"
    )

    config = [{"grok": {"match": _MATCH}}]
    predicted = logs.test_transformer(transformerConfig=config, logEventMessages=_EVENTS)
    predicted_fields = sorted(
        (json.loads(t["transformedEventMessage"]) for t in predicted["transformedLogs"]),
        key=lambda d: d["client"],
    )
    expected = sorted(
        ({"client": e.split(" ")[0], "upstream": e.split(" ")[1]} for e in _EVENTS),
        key=lambda d: d["client"],
    )
    assert predicted_fields == expected, (
        f"TestTransformer should split each event into {expected!r}, got {predicted_fields!r}"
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

    records = _ingested_records(logs, group, start_s, len(_EVENTS))
    by_message = {r.get("@message"): r for r in records}
    assert sorted(by_message) == sorted(_EVENTS), (
        f"the stored messages should be the raw events {sorted(_EVENTS)!r}, got {sorted(by_message)!r}"
    )
    for event in _EVENTS:
        record = by_message[event]
        client, upstream = event.split(" ")
        observed = (record.get("client"), record.get("upstream"))
        assert observed == (client, upstream), (
            f"the ingested event {event!r} should carry client/upstream {(client, upstream)!r}, "
            f"got {observed!r} in {record!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
