"""decrease-retention-stream-id-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "decrease-retention-stream-id-length-bounds-rejected"
GROUP = "retention"
SERVICES = ["kinesis"]

_OVER_MESSAGES = {
    "2 validation errors detected: "
    "Value 'p3n8r1t6v0w2y4z7a9c5-q8sx' at 'streamId' failed to satisfy constraint: Member must have length less than or equal to 24; "
    "Value 'p3n8r1t6v0w2y4z7a9c5-q8sx' at 'streamId' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z0-9]{20}-[a-z0-9]{3}",
    "2 validation errors detected: "
    "Value 'p3n8r1t6v0w2y4z7a9c5-q8sx' at 'streamId' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z0-9]{20}-[a-z0-9]{3}; "
    "Value 'p3n8r1t6v0w2y4z7a9c5-q8sx' at 'streamId' failed to satisfy constraint: Member must have length less than or equal to 24",
}

_EMPTY_MESSAGES = {
    "2 validation errors detected: "
    "Value '' at 'streamId' failed to satisfy constraint: Member must have length greater than or equal to 1; "
    "Value '' at 'streamId' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z0-9]{20}-[a-z0-9]{3}",
    "2 validation errors detected: "
    "Value '' at 'streamId' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-z0-9]{20}-[a-z0-9]{3}; "
    "Value '' at 'streamId' failed to satisfy constraint: Member must have length greater than or equal to 1",
}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the decrease to be refused, but it answered {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _summary(kinesis, name: str, *, budget_s: float = 240.0) -> dict:
    """The stream's summary once it is ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        summary = kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        assert time.monotonic() < deadline, (
            f"stream {name} still {summary['StreamStatus']!r} after {budget_s}s"
        )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DecreaseStreamRetentionPeriod refuses a 25-character or empty StreamId on both its length
    and its pattern and leaves retention unchanged; the decrease naming only the stream applies.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_DecreaseStreamRetentionPeriod.html
    """
    # The SDK checks only a string's minimum length; an empty StreamId must reach the service.
    kinesis = ctx.client("kinesis", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-behav-kin-sid-")
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True),
        "ResourceNotFoundException",
    ))
    _summary(kinesis, name)
    kinesis.increase_stream_retention_period(StreamName=name, RetentionPeriodHours=48)
    raised = _summary(kinesis, name)["RetentionPeriodHours"]
    assert raised == 48, f"retention after the increase to 48 hours was {raised!r}"

    # AWS lists the two broken constraints in no fixed order.
    over = "p3n8r1t6v0w2y4z7a9c5-q8sx"
    code, message = _refusal(lambda: kinesis.decrease_stream_retention_period(
        StreamName=name, RetentionPeriodHours=24, StreamId=over))
    assert code == "ValidationException", (
        f"a 25-character StreamId was refused with {code!r}, not ValidationException: {message!r}"
    )
    assert message in _OVER_MESSAGES, (
        f"a 25-character StreamId gave {message!r}; expected one of {sorted(_OVER_MESSAGES)!r}"
    )

    code, message = _refusal(lambda: kinesis.decrease_stream_retention_period(
        StreamName=name, RetentionPeriodHours=24, StreamId=""))
    assert code == "ValidationException", (
        f"an empty StreamId was refused with {code!r}, not ValidationException: {message!r}"
    )
    assert message in _EMPTY_MESSAGES, (
        f"an empty StreamId gave {message!r}; expected one of {sorted(_EMPTY_MESSAGES)!r}"
    )

    held = _summary(kinesis, name)["RetentionPeriodHours"]
    assert held == 48, f"retention became {held!r} after refused decreases, expected 48"

    kinesis.decrease_stream_retention_period(StreamName=name, RetentionPeriodHours=24)
    lowered = _summary(kinesis, name)["RetentionPeriodHours"]
    assert lowered == 24, f"the same decrease naming only the stream left retention at {lowered!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
