"""grok-monthnum-on-parsed-field-accepts-one-to-twelve."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-monthnum-on-parsed-field-accepts-one-to-twelve"
GROUP = "transformers"
SERVICES = ["logs"]

_IN_RANGE = ["5", "05", "12"]
_OUT_OF_RANGE = ["13", "0"]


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


def _rows(logs, group, query, since_s):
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
    """Grok MONTHNUM, run on a field parseJSON extracted, captures months 1-12 with or without a
    leading zero as written, and captures nothing for 13 or 0.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-month-")
    stream = "billing-lines"
    marker = ctx.unique_name("monthrun")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    config = [
        {"parseJSON": {}},
        {"grok": {"source": "period", "match": "month=%{MONTHNUM:month} of %{GREEDYDATA:cycle}"}},
    ]
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=config)

    lines = {
        month: json.dumps({"run": marker, "seq": i, "period": f"month={month} of cycle-{i}"})
        for i, month in enumerate(_IN_RANGE + _OUT_OF_RANGE)
    }
    since_s = int(time.time()) - 300
    base_ms = int(time.time() * 1000)
    events = [{"timestamp": base_ms + i, "message": m} for i, m in enumerate(lines.values())]
    resp = logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=events)
    assert "rejectedLogEventsInfo" not in resp, f"PutLogEvents rejected events: {resp!r}"

    query = f'fields @message, month, cycle | filter @message like "{marker}"'
    rows = []
    for attempt in range(10):
        rows = _rows(logs, group, query, since_s)
        if len(rows) >= len(lines):
            break
        # a fresh group's events reach Insights after a short indexing delay
        time.sleep(min(2 ** (attempt + 1), 20))
    stored = {row["@message"]: row for row in rows}
    assert sorted(stored) == sorted(lines.values()), (
        f"Insights should return each raw line once: expected {sorted(lines.values())!r}, "
        f"got {rows!r}"
    )

    for i, month in enumerate(_IN_RANGE):
        row = stored[lines[month]]
        assert row.get("month") == month, (
            f"MONTHNUM should capture {month!r} exactly as written; the row was {row!r}"
        )
        assert row.get("cycle") == f"cycle-{i}", (
            f"the pattern after the month should capture 'cycle-{i}'; the row was {row!r}"
        )
    for month in _OUT_OF_RANGE:
        row = stored[lines[month]]
        assert "month" not in row and "cycle" not in row, (
            f"{month!r} is no month number, so grok must capture nothing; got {row!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
