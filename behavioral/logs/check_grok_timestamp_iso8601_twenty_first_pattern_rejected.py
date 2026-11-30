"""grok-timestamp-iso8601-twenty-first-pattern-rejected."""
from __future__ import annotations

import string
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-timestamp-iso8601-twenty-first-pattern-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

TS_LIMIT = 20


def _stamp_config(n: int) -> list[dict]:
    # One-letter capture names keep 21 patterns inside the 512-character match bound.
    letters = string.ascii_lowercase[:n]
    return [{"grok": {"match": " ".join(f"%{{TIMESTAMP_ISO8601:{c}}}" for c in letters)}}]


def _rejection(request) -> tuple[str, str]:
    """(code, message) of the refused ``request``; an accepted request fails the check."""
    try:
        body = request()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was not refused: {body!r}")


def _delete_group_later(logs, name: str):
    def later() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return later


def _row_with(logs, group: str, cols: list[str], near_s: int) -> dict:
    """Poll a Logs Insights ``fields`` query until a row has every column in ``cols``."""
    for tries in range(6):
        qid = logs.start_query(
            logGroupNames=[group], startTime=near_s - 120, endTime=near_s + 600,
            queryString="fields " + ", ".join(cols),
        )["queryId"]
        for _ in range(8):
            page = logs.get_query_results(queryId=qid)
            if page["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert page["status"] == "Complete", f"Insights returned status {page['status']!r}"
        for entry in page["results"]:
            row = {f["field"]: f["value"] for f in entry}
            if all(c in row for c in cols):
                return row
        # A just-ingested event takes a few seconds to become queryable.
        time.sleep(min(5 * (tries + 1), 20))
    raise AssertionError(f"no Insights row had all of {cols!r}")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A grok processor accepts at most 20 TIMESTAMP_ISO8601 patterns: a 21st is refused and
    leaves the transformer as stored, and 20 capture UTC and offset ISO 8601 stamps verbatim.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-ts-")
    stream = "stamps"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_delete_group_later(logs, group))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    twenty = _stamp_config(TS_LIMIT)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=twenty)
    on_file = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert on_file == twenty, f"the 20-timestamp transformer read back as {on_file!r}"

    twenty_one = _stamp_config(TS_LIMIT + 1)
    expected = ("InvalidParameterException", "Grok parser supports a maximum of 20 patterns")
    answer = _rejection(
        lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=twenty_one))
    assert answer == expected, f"PutTransformer with 21 timestamps gave {answer!r}"

    on_file = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert on_file == twenty, f"the refused PutTransformer left {on_file!r} stored"

    # Stamps taken from the live clock, alternating a Z suffix and a +05:30 offset.
    start = datetime.now(timezone.utc).replace(microsecond=0)
    stamps = [
        (start - timedelta(minutes=7 * k)).strftime("%Y-%m-%dT%H:%M:%S")
        + ("Z" if k % 2 else "+05:30")
        for k in range(TS_LIMIT + 1)
    ]
    answer = _rejection(lambda: logs.test_transformer(
        transformerConfig=twenty_one, logEventMessages=[" ".join(stamps)]))
    assert answer == expected, f"TestTransformer with 21 timestamps gave {answer!r}"

    put_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": put_ms, "message": " ".join(stamps[:TS_LIMIT])}],
    )
    cols = list(string.ascii_lowercase[:TS_LIMIT])
    row = _row_with(logs, group, cols, put_ms // 1000)
    captured = [row[c] for c in cols]
    assert captured == stamps[:TS_LIMIT], (
        f"Insights saw {captured!r} for the ingested stamps {stamps[:TS_LIMIT]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
