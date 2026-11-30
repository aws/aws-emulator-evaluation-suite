"""grok-httpdate-needs-its-offset-on-ingest."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-httpdate-needs-its-offset-on-ingest"
GROUP = "transformers"
SERVICES = ["logs"]

# Abbreviated month with a four-digit year, and a full month name with a two-digit year and
# single-digit day and hour: both are HTTPDATE forms.
_STAMPS = ["23/Nov/2024:14:30:00 +0640", "5/January/24:9:05:07 -0800"]
# The same clock reading with no numeric offset, and an ISO-8601 reading: neither is HTTPDATE.
_NOT_STAMPS = ["23/Nov/2024:14:30:00", "2024-11-23T14:30:00+0640"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _query_once(logs, group, query, since_s):
    """Rows of one finished Insights query on ``group``, each row a field->value dict."""
    query_id = logs.start_query(
        logGroupName=group, startTime=since_s, endTime=int(time.time()) + 300, queryString=query
    )["queryId"]
    for _ in range(10):
        page = logs.get_query_results(queryId=query_id)
        if page["status"] in ("Complete", "Failed", "Cancelled", "Timeout", "Unknown"):
            assert page["status"] == "Complete", f"Insights query ended {page['status']!r}: {page!r}"
            return [{f["field"]: f["value"] for f in row} for row in page["results"]]
        time.sleep(3)
    raise AssertionError(f"Insights query {query!r} did not finish within its polls")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Grok HTTPDATE captures day/month-name/year:time stamps only when the numeric offset follows,
    and what ingest stores for a matching line equals what TestTransformer returns for it.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-httpdate-")
    stream = "access-lines"
    marker = ctx.unique_name("daterun")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    config = [{"grok": {"match": "%{HTTPDATE:stamp} %{GREEDYDATA:request}"}}]
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=config)

    matching = [f"{s} GET /{marker}/{i}" for i, s in enumerate(_STAMPS)]
    unmatched = [f"{s} GET /{marker}/x{i}" for i, s in enumerate(_NOT_STAMPS)]

    dry = logs.test_transformer(transformerConfig=config, logEventMessages=matching)
    dry_fields = {t["eventMessage"]: json.loads(t["transformedEventMessage"])
                  for t in dry["transformedLogs"]}
    for stamp, line in zip(_STAMPS, matching):
        want = {"stamp": stamp, "request": line[len(stamp) + 1:]}
        assert dry_fields.get(line) == want, (
            f"TestTransformer should split {line!r} into {want!r}; got {dry_fields.get(line)!r}"
        )

    since_s = int(time.time()) - 300
    base_ms = int(time.time() * 1000)
    lines = matching + unmatched
    events = [{"timestamp": base_ms + i, "message": m} for i, m in enumerate(lines)]
    resp = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)
    assert "rejectedLogEventsInfo" not in resp, f"PutLogEvents rejected events: {resp!r}"

    query = f'fields @message, stamp, request | filter @message like "{marker}"'
    rows = []
    for attempt in range(10):
        rows = _query_once(logs, group, query, since_s)
        if len(rows) >= len(lines):
            break
        # a fresh group's events reach Insights after a short indexing delay
        time.sleep(min(2 ** (attempt + 1), 20))
    stored = {row["@message"]: row for row in rows}
    assert sorted(stored) == sorted(lines), (
        f"Insights should return each raw line once: expected {sorted(lines)!r}, got {rows!r}"
    )

    for line in matching:
        got = {k: v for k, v in stored[line].items() if k in ("stamp", "request")}
        assert got == dry_fields[line], (
            f"ingest stored {got!r} for {line!r}, but TestTransformer returned {dry_fields[line]!r}"
        )
    for line in unmatched:
        row = stored[line]
        assert "stamp" not in row and "request" not in row, (
            f"{line!r} has no HTTPDATE stamp, so it must stay unparsed; got {row!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
