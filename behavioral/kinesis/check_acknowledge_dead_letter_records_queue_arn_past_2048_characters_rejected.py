"""acknowledge-dead-letter-records-queue-arn-past-2048-characters-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acknowledge-dead-letter-records-queue-arn-past-2048-characters-rejected"
GROUP = "queue-validation"
SERVICES = ["kinesis"]

_HANDLE = "handle-this-queue-never-issued"


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` meets; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _gone_or_raise(undo, missing: str):
    """A cleanup that runs ``undo``; only the ``missing`` code counts as already gone."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return cleanup


def _poll(read, done, what: str, budget_s: float = 180.0):
    """Call ``read`` until ``done`` holds for its answer, within ``budget_s`` seconds."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; last read {answer!r}")
        time.sleep(2)


def _delete_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 15}
    )


def _delete_queue(kin, arn: str) -> None:
    kin.delete_queue(QueueARN=arn)

    def absent() -> bool:
        try:
            kin.describe_queue(QueueARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(absent, bool, "the deleted queue reading as not found", 25.0)


def _padded(arn: str, total: int) -> str:
    """The queue's own ARN extended by a further path segment to exactly ``total`` characters."""
    pad = total - len(arn) - 1
    assert pad > 0, f"the queue ARN is already {len(arn)} characters long"
    return f"{arn}/{'p' * pad}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AcknowledgeDeadLetterQueueRecords refuses a QueueARN of 2049 characters on its length, judges
    one of 2048 past that bound on the queue name it carries, and answers the queue's own ARN.
    """
    kin = ctx.client("kinesis")
    raw = ctx.client("kinesis", config=Config(parameter_validation=False))
    stream = ctx.unique_name("sim2real-behav-kdlq-")
    queue = ctx.unique_name("sim2real-behav-kdlqq-")

    kin.create_stream(
        StreamName=stream,
        StreamModeDetails={"StreamMode": "ON_DEMAND"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_or_raise(lambda: _delete_stream(kin, stream), "ResourceNotFoundException"))
    summary = _poll(
        lambda: kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE",
        "the stream reaching ACTIVE",
    )

    made = kin.create_queue(
        QueueName=queue,
        StreamConfigurationList=[
            {"StreamARN": summary["StreamARN"], "StartingPosition": {"Type": "LATEST"}}
        ],
        Tags={"sim2real": CHECK},
    )["QueueDescription"]
    arn = made["QueueARN"]
    ctx.on_cleanup(_gone_or_raise(lambda: _delete_queue(kin, arn), "ResourceNotFoundException"))
    _poll(
        lambda: kin.describe_queue(QueueARN=arn)["QueueDescription"],
        lambda q: q["QueueStatus"] == "ACTIVE",
        "the queue reaching ACTIVE",
    )

    entries = [{"ReceiptHandle": _HANDLE}]

    own = kin.acknowledge_dead_letter_queue_records(QueueARN=arn, Entries=entries)
    assert own["Successful"] == [], f"an unissued handle was acknowledged: {own['Successful']!r}"
    assert own["Failed"] == [
        {
            "ReceiptHandle": _HANDLE,
            "ErrorCode": "InvalidArgumentException",
            "ErrorMessage": "The receipt handle is not valid.",
        }
    ], f"the queue's own ARN answered the unissued handle with {own['Failed']!r}"

    over = _padded(arn, 2049)
    code, message = _refused(
        lambda: raw.acknowledge_dead_letter_queue_records(QueueARN=over, Entries=entries)
    )
    want = (
        "Value for parameter QueueARN is invalid. "
        "Reason: must have length less than or equal to 2048."
    )
    assert (code, message) == ("InvalidArgumentException", want), (
        f"a 2049-character QueueARN was refused with {code!r}, message ending {message[-120:]!r}"
    )

    at_limit = _padded(arn, 2048)
    code, message = _refused(
        lambda: raw.acknowledge_dead_letter_queue_records(QueueARN=at_limit, Entries=entries)
    )
    want = (
        "Value for parameter QueueARN is invalid. "
        "Reason: queue name contains invalid characters."
    )
    assert (code, message) == ("InvalidArgumentException", want), (
        f"a 2048-character QueueARN was refused with {code!r}, message ending {message[-120:]!r}"
    )

    after = kin.describe_queue(QueueARN=arn)["QueueDescription"]
    assert (after["QueueName"], after["QueueStatus"]) == (queue, "ACTIVE"), (
        f"after the refusals the queue reads {after['QueueName']!r} in {after['QueueStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
