"""grok-date-us-twenty-captures-both-separators-twenty-first-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-date-us-twenty-captures-both-separators-twenty-first-rejected"
GROUP = "transformers"
SERVICES = ["logs"]

_PATTERN = "DATE_US"
_LIMIT = 20
_FIELD_PREFIX = "d"


def _grok(count: int) -> str:
    """A grok match of ``count`` space-separated captures of the pattern under test."""
    return " ".join(f"%{{{_PATTERN}:{_FIELD_PREFIX}{i:02d}}}" for i in range(1, count + 1))


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _gone_ok(undo):
    """A teardown that treats only ResourceNotFoundException as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _run


def _installed_match(logs, group: str) -> str:
    """The match of the single grok processor GetTransformer reports for ``group``."""
    config = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert len(config) == 1 and "grok" in config[0], (
        f"expected one grok processor on {group!r}, GetTransformer reported {config!r}"
    )
    return config[0]["grok"]["match"]


def _queried_row(logs, group: str, fields: list[str], since_s: int) -> dict:
    """The one event of ``group`` as Insights returns ``@message`` and ``fields`` for it."""
    deadline = time.monotonic() + 300
    delay = 2.0
    row = {}
    while time.monotonic() < deadline:
        query_id = logs.start_query(
            logGroupIdentifiers=[group],
            startTime=since_s,
            endTime=int(time.time()) + 300,
            queryString="fields @message, " + ", ".join(fields) + " | limit 5",
        )["queryId"]
        for _ in range(10):
            page = logs.get_query_results(queryId=query_id)
            if page["status"] not in ("Scheduled", "Running"):
                break
            time.sleep(2)
        assert page["status"] == "Complete", f"the Insights query ended {page['status']!r}"
        rows = page["results"]
        assert len(rows) <= 1, f"expected the one ingested event, the query found {len(rows)}"
        if rows:
            row = {f["field"]: f["value"] for f in rows[0]}
            if all(name in row for name in fields):
                return row
        # Insights indexes a new log group's first events with a delay of about a minute.
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError(f"no queried row of {group!r} carried {fields!r}; last row {row!r}")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A grok match may use DATE_US twenty times: slash and dash dates with one- or two-digit
    parts and two- or four-digit years extract as written; a twenty-first is refused.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-dateus-")
    stream = ctx.unique_name("sim2real-grok-stream-")
    values = [
        "11/23/2024", "1-01-24", "3/7/1999", "12-31-23", "07/04/76",
        "2-9-2001", "10/10/10", "6-15-1985", "9/30/2030", "04-01-04",
        "1/1/2000", "8-8-88", "12/25/2025", "5-05-2005", "2/29/2024",
        "11-11-11", "3/03/33", "7-4-1776", "10/31/99", "6/6/2066",
    ]
    assert len(values) == _LIMIT, f"the event must carry {_LIMIT} values, it has {len(values)}"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda g=group: logs.delete_log_group(logGroupName=g)))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    at_limit = _grok(_LIMIT)
    over_limit = _grok(_LIMIT + 1)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=[{"grok": {"match": at_limit}}])
    ctx.on_cleanup(_gone_ok(lambda g=group: logs.delete_transformer(logGroupIdentifier=g)))
    installed = _installed_match(logs, group)
    assert installed == at_limit, f"GetTransformer reported match {installed!r}, put {at_limit!r}"

    got = _refusal(
        lambda: logs.put_transformer(
            logGroupIdentifier=group, transformerConfig=[{"grok": {"match": over_limit}}]
        )
    )
    expected = ("InvalidParameterException", "Grok parser supports a maximum of 20 patterns")
    assert got == expected, f"{_LIMIT + 1} {_PATTERN} captures were refused with {got!r}, expected {expected!r}"

    after = _installed_match(logs, group)
    assert after == at_limit, (
        f"the refused replacement changed the installed match to {after!r}; it must stay {at_limit!r}"
    )

    written = " ".join(values)
    since_s = int(time.time()) - 600
    put = logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": written}],
    )
    assert "rejectedLogEventsInfo" not in put, f"the event was rejected on ingest: {put!r}"

    expected_fields = {f"{_FIELD_PREFIX}{i:02d}": v for i, v in enumerate(values, start=1)}
    row = _queried_row(logs, group, list(expected_fields), since_s)
    extracted = {k: row[k] for k in expected_fields}
    assert extracted == expected_fields, (
        f"the at-limit {_PATTERN} transformer extracted {extracted!r} from {written!r}, "
        f"expected {expected_fields!r}"
    )
    assert row["@message"] == written, (
        f"the stored raw event is {row['@message']!r}, expected the bytes written {written!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
