"""deregister-stream-consumer-empty-name-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deregister-stream-consumer-empty-name-rejected"
GROUP = "consumers"
SERVICES = ["kinesis"]

_EMPTY_NAME_MESSAGES = {
    "2 validation errors detected: "
    "Value '' at 'consumerName' failed to satisfy constraint: Member must have length greater than or equal to 1; "
    "Value '' at 'consumerName' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    "2 validation errors detected: "
    "Value '' at 'consumerName' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+; "
    "Value '' at 'consumerName' failed to satisfy constraint: Member must have length greater than or equal to 1",
}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the deregister to be refused, but it answered {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what: str, *, budget_s: float = 240.0):
    """``read()`` repeated until ``done(value)`` holds; raises naming ``what`` past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{what} not reached in {budget_s}s: last {value!r}"
        time.sleep(2)


def _consumer_status(kinesis, stream_arn: str, name: str) -> str:
    """The consumer's status, or "GONE" once DescribeStreamConsumer no longer finds it."""
    try:
        desc = kinesis.describe_stream_consumer(StreamARN=stream_arn, ConsumerName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise
    return desc["ConsumerDescription"]["ConsumerStatus"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeregisterStreamConsumer refuses an empty ConsumerName on its minimum length and its
    charset, the consumer stays ACTIVE, and the deregister naming the consumer removes it.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_DeregisterStreamConsumer.html
    """
    # The SDK refuses an empty string itself; it must reach the service.
    kinesis = ctx.client("kinesis", config=Config(parameter_validation=False))
    stream = ctx.unique_name("sim2real-behav-kin-dereg-")
    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException",
    ))
    summary = _until(
        lambda: kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", f"stream {stream} ACTIVE",
    )
    stream_arn = summary["StreamARN"]

    consumer = ctx.unique_name("sim2real-behav-efo-")
    kinesis.register_stream_consumer(StreamARN=stream_arn, ConsumerName=consumer)
    ctx.on_cleanup(_teardown(
        lambda: kinesis.deregister_stream_consumer(StreamARN=stream_arn, ConsumerName=consumer),
        "ResourceNotFoundException",
    ))
    _until(lambda: _consumer_status(kinesis, stream_arn, consumer), lambda s: s == "ACTIVE",
           f"consumer {consumer} ACTIVE")

    code, message = _refusal(
        lambda: kinesis.deregister_stream_consumer(StreamARN=stream_arn, ConsumerName=""))
    assert code == "ValidationException", (
        f"an empty ConsumerName was refused with {code!r}, not ValidationException: {message!r}"
    )
    # AWS lists the two broken constraints in no fixed order.
    assert message in _EMPTY_NAME_MESSAGES, (
        f"an empty ConsumerName gave {message!r}; expected one of {sorted(_EMPTY_NAME_MESSAGES)!r}"
    )

    still = _consumer_status(kinesis, stream_arn, consumer)
    assert still == "ACTIVE", f"after the refused deregister the consumer is {still!r}, not ACTIVE"

    kinesis.deregister_stream_consumer(StreamARN=stream_arn, ConsumerName=consumer)
    _until(lambda: _consumer_status(kinesis, stream_arn, consumer), lambda s: s == "GONE",
           f"consumer {consumer} deregistered")
    listed = [
        c["ConsumerName"]
        for page in kinesis.get_paginator("list_stream_consumers").paginate(StreamARN=stream_arn)
        for c in page["Consumers"]
    ]
    assert consumer not in listed, f"the deregistered consumer still lists: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
