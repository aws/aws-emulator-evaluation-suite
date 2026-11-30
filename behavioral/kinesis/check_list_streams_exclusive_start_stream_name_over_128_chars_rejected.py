"""list-streams-exclusive-start-stream-name-over-128-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-streams-exclusive-start-stream-name-over-128-chars-rejected"
GROUP = "input-validation"
SERVICES = ["kinesis"]


def _refusal(call):
    """Run ``call`` and return its (code, message); an accepted call is itself a failure."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call was accepted where a refusal was expected")


def _await_active(kinesis, name, budget_s=180.0):
    deadline = time.monotonic() + budget_s
    while True:
        status = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"][
            "StreamStatus"
        ]
        if status == "ACTIVE":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {status!r} for {budget_s}s, expected ACTIVE")
        time.sleep(2)


def _drop_stream(kinesis, name):
    """Delete the stream; a stream already gone counts as deleted."""
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _first_after(kinesis, start, want, budget_s=30.0):
    """Poll ListStreams(Limit=1) from ``start`` until its one name is ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        names = kinesis.list_streams(Limit=1, ExclusiveStartStreamName=start)["StreamNames"]
        if names == [want]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"ListStreams after the marker returned {names!r}, want [{want!r}]")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStreams refuses a 129-character ExclusiveStartStreamName with ValidationException,
    while a 128-character marker sorting between two created streams lists the later one next."""
    kinesis = ctx.client("kinesis")
    base = ctx.unique_name("sim2real-kds-liststart-")
    early, late = f"{base}-a", f"{base}-b"
    for name in (early, late):
        kinesis.create_stream(
            StreamName=name,
            ShardCount=1,
            StreamModeDetails={"StreamMode": "PROVISIONED"},
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(lambda n=name: _drop_stream(kinesis, n))
    for name in (early, late):
        _await_active(kinesis, name)

    # Padding the earlier name with '0' keeps the marker after it and before the later one.
    at_limit = early.ljust(128, "0")
    too_long = early.ljust(129, "0")
    assert early < at_limit < late, "the 128-character marker does not sort between the streams"

    got = _refusal(lambda: kinesis.list_streams(Limit=1, ExclusiveStartStreamName=too_long))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'exclusiveStartStreamName' failed "
        "to satisfy constraint: Member must have length less than or equal to 128",
    )
    assert got == expected, f"129-character marker: expected {expected!r}, got {got!r}"

    _first_after(kinesis, at_limit, late)
    _first_after(kinesis, early, late)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
