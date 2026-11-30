"""put-log-events-event-count-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'put-log-events-event-count-bounds-rejected'
GROUP = 'log-events'
SERVICES = ['logs']

_BATCH_CEILING = 10000


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the batch was expected to be refused but was accepted: {answer!r}")


def _stream_messages(logs, group: str, stream: str) -> list[str]:
    """Every message in the stream, oldest first, following the forward token to its end."""
    seen: list[str] = []
    kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
    while True:
        page = logs.get_log_events(**kwargs)
        seen.extend(e["message"] for e in page["events"])
        token = page["nextForwardToken"]
        if token == kwargs.get("nextToken"):
            return seen
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A PutLogEvents batch of zero events or of one event over 10,000 is refused and stores nothing,
    while a batch of exactly 10,000 events is accepted whole and every event reads back.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutLogEvents.html
    """
    logs = ctx.client("logs")
    unchecked = ctx.client("logs", config=Config(parameter_validation=False))
    group = ctx.unique_name("sim2real-behav-logs-batch-")
    stream = "count-bounds"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    stamp = int(time.time() * 1000)

    empty_code, empty_msg = _refusal(
        lambda: unchecked.put_log_events(logGroupName=group, logStreamName=stream, logEvents=[])
    )
    assert empty_code == "InvalidParameterException", (
        f"an empty batch was refused with {empty_code!r}, expected InvalidParameterException"
    )
    assert empty_msg == (
        "1 validation error detected: Value at 'logEvents' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1"
    ), f"an empty batch was refused with message {empty_msg!r}"

    over = [{"timestamp": stamp, "message": f"over-{i:05d}"} for i in range(_BATCH_CEILING + 1)]
    over_code, over_msg = _refusal(
        lambda: logs.put_log_events(logGroupName=group, logStreamName=stream, logEvents=over)
    )
    assert over_code == "InvalidParameterException", (
        f"a batch of {len(over)} events was refused with {over_code!r}, "
        "expected InvalidParameterException"
    )
    assert over_msg == (
        "1 validation error detected: Value at 'logEvents' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_BATCH_CEILING}"
    ), f"a batch of {len(over)} events was refused with message {over_msg!r}"

    kept = [f"kept-{i:05d}" for i in range(_BATCH_CEILING)]
    accepted = logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": stamp, "message": m} for m in kept],
    )
    assert "rejectedLogEventsInfo" not in accepted, (
        f"a batch of exactly {_BATCH_CEILING} events had events rejected: "
        f"{accepted['rejectedLogEventsInfo']!r}"
    )

    # Ingested events become readable shortly after the call returns; poll until all are there.
    stored: list[str] = []
    for _ in range(20):
        stored = _stream_messages(logs, group, stream)
        if len(stored) >= _BATCH_CEILING or _time_left(ctx) < 30:
            break
        time.sleep(2)

    assert len(stored) == _BATCH_CEILING, (
        f"the stream holds {len(stored)} events after a {_BATCH_CEILING}-event batch was accepted"
    )
    # Equality also proves that no event of the refused oversized batch was stored.
    assert sorted(stored) == kept, (
        f"the stream's events differ from the accepted batch: missing "
        f"{sorted(set(kept) - set(stored))[:5]!r}, unexpected {sorted(set(stored) - set(kept))[:5]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
