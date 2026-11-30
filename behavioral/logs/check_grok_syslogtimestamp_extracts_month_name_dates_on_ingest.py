"""grok-syslogtimestamp-extracts-month-name-dates-on-ingest."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-syslogtimestamp-extracts-month-name-dates-on-ingest"
GROUP = "transformers"
SERVICES = ["logs"]

_STAMPS = ["Nov 29 14:30:00", "January 5 9:07:3"]
_NOT_A_STAMP = "2031-11-29T14:30:00Z"


def _gone_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _insights_rows(logs, group: str, start_s: int, end_s: int) -> list:
    """Run one Logs Insights query over ``group`` and return its rows as dicts."""
    qid = logs.start_query(
        logGroupNames=[group],
        startTime=start_s,
        endTime=end_s,
        queryString="fields @timestamp, @message, dateTime | sort @timestamp asc",
    )["queryId"]
    deadline = time.monotonic() + 90
    while True:
        res = logs.get_query_results(queryId=qid)
        if res["status"] == "Complete":
            return [{f["field"]: f["value"] for f in row} for row in res["results"]]
        assert res["status"] in ("Scheduled", "Running"), f"query ended {res['status']!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"the query was still {res['status']!r} after 90 s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A grok SYSLOGTIMESTAMP transformer captures abbreviated and full month-name timestamps with
    one-digit day, hour and second into its named field at ingestion, and an ISO date gets none.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html#CloudWatch-Logs-Transformation-Grok
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-syslog-")
    stream = "syslog"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _gone_ok(lambda: logs.delete_log_group(logGroupName=group)))
    logs.put_transformer(
        logGroupIdentifier=group,
        transformerConfig=[{"grok": {"match": "%{SYSLOGTIMESTAMP:dateTime}"}}],
    )
    ctx.on_cleanup(lambda: _gone_ok(lambda: logs.delete_transformer(logGroupIdentifier=group)))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    sent = _STAMPS + [_NOT_A_STAMP]
    base = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": base + n, "message": m} for n, m in enumerate(sent)],
    )
    start_s, end_s = base // 1000 - 60, base // 1000 + 300

    # Events reach Logs Insights shortly after ingestion; requery, backing off, until all are there.
    pause = 2.0
    for _ in range(10):
        rows = _insights_rows(logs, group, start_s, end_s)
        if len(rows) == len(sent):
            break
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    else:
        raise AssertionError(f"Insights saw {len(rows)} of {len(sent)} events: {rows!r}")

    captured = [r.get("dateTime") for r in rows]
    assert captured == _STAMPS + [None], (
        f"dateTime per event, oldest first, was {captured!r}; expected {_STAMPS + [None]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
