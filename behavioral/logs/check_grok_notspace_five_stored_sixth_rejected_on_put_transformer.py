"""grok-notspace-five-stored-sixth-rejected-on-put-transformer."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-notspace-five-stored-sixth-rejected-on-put-transformer"
GROUP = "transformers"
SERVICES = ["logs"]

_CAP = 5
_TOKENS = ["DELETE", "/orders/77?force=1", "ops+audit@example.org", "rc=409", "a|b|c"]


def _notspace_match(count: int) -> str:
    """A grok match holding ``count`` NOTSPACE captures named f1 .. f<count>."""
    return " ".join("%{NOTSPACE:f" + str(n) + "}" for n in range(1, count + 1))


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _cap(ctx, wanted: float, margin: float = 30.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _stored_config(ctx, logs, group: str, want: list) -> list:
    """The transformer GetTransformer reports for ``group``, read until it equals ``want``."""
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while True:
        config = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
        if config == want or time.monotonic() > deadline:
            return config
        time.sleep(2)


def _ingested_row(ctx, logs, group: str, fields: list[str]) -> dict:
    """The one event of ``group`` as Insights returns it, ``fields`` and ``@message`` keyed by name."""
    deadline = time.monotonic() + _cap(ctx, 180.0)
    now = int(time.time())
    query = "fields @message, " + ", ".join(fields) + " | limit 5"
    for _ in range(10):
        qid = logs.start_query(
            logGroupName=group, startTime=now - 600, endTime=now + 600, queryString=query
        )["queryId"]
        while True:
            page = logs.get_query_results(queryId=qid)
            if page["status"] not in ("Scheduled", "Running"):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"the Insights query was still {page['status']!r} at the deadline")
            time.sleep(1)
        assert page["status"] == "Complete", f"the Insights query ended {page['status']!r}"
        rows = page["results"]
        assert len(rows) <= 1, f"the group holds one event, the query returned {len(rows)} rows"
        if rows:
            return {cell["field"]: cell["value"] for cell in rows[0]}
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    raise AssertionError("the ingested event never became visible to a Logs Insights query")


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A log group's grok transformer may use NOTSPACE five times; a sixth is refused with
    InvalidParameterException, the stored transformer stays, and it splits ingested events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-notspace-")
    stream = "events"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_group(logs, g))

    at_cap = [{"grok": {"match": _notspace_match(_CAP)}}]
    over_cap = [{"grok": {"match": _notspace_match(_CAP + 1)}}]

    logs.put_transformer(logGroupIdentifier=group, transformerConfig=at_cap)
    stored = _stored_config(ctx, logs, group, at_cap)
    assert stored == at_cap, f"GetTransformer reported {stored!r}, expected the five-NOTSPACE {at_cap!r}"

    got = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=over_cap))
    want = ("InvalidParameterException",
            f"Pattern 'NOTSPACE' is used more than the allowed limit of {_CAP} times")
    assert got == want, f"{_CAP + 1} NOTSPACE captures were refused with {got!r}, expected {want!r}"

    kept = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert kept == at_cap, f"the refused put changed the stored transformer to {kept!r}"

    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    written = " ".join(_TOKENS)
    put = logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": written}],
    )
    assert "rejectedLogEventsInfo" not in put, f"the event was rejected on ingest: {put!r}"

    names = [f"f{n}" for n in range(1, _CAP + 1)]
    row = _ingested_row(ctx, logs, group, names)
    extracted = {name: row.get(name) for name in names}
    expected = dict(zip(names, _TOKENS))
    assert extracted == expected, f"the ingested event carries {extracted!r}, expected {expected!r}"
    assert row.get("@message") == written, (
        f"the stored raw event is {row.get('@message')!r}, expected the bytes written {written!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
