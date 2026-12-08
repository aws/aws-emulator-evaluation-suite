"""receive-wait-time-below-zero-rejected-beside-one-second-long-poll."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receive-wait-time-below-zero-rejected-beside-one-second-long-poll"
GROUP = "long-polling"
SERVICES = ["sqs"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the receive was accepted but should have been refused: {got!r}")


def _gone(fn, code: str):
    """Run the delete ``fn``; only the queue's own not-found code means it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != code:
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A ReceiveMessage wait of -1 s is refused and leaves the message untouched, while the 1 s
    minimum long poll on the same queue delivers it with a receive count of 1.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-waitfloor-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "receive-wait-floor"})["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _gone(lambda: sqs.delete_queue(QueueUrl=u),
                                       "AWS.SimpleQueueService.NonExistentQueue"))

    body = f"wait-floor-{name[-8:]}"
    sent = sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]

    got = _refusal(lambda: sqs.receive_message(QueueUrl=url, WaitTimeSeconds=-1,
                                               MaxNumberOfMessages=10))
    want = ("InvalidParameterValue",
            "Value -1 for parameter WaitTimeSeconds is invalid. "
            "Reason: Must be >= 0 and <= 20, if provided.")
    assert got == want, f"ReceiveMessage(WaitTimeSeconds=-1) answered {got!r}, expected {want!r}"

    # The legal neighbour: 1 s is the shortest long poll, which queries every server.
    msgs = []
    for _ in range(5):
        msgs = sqs.receive_message(
            QueueUrl=url, WaitTimeSeconds=1, MaxNumberOfMessages=10,
            MessageSystemAttributeNames=["ApproximateReceiveCount"],
        ).get("Messages", [])
        if msgs:
            break
    assert [m["MessageId"] for m in msgs] == [sent], (
        f"a 1 s long poll returned {[m.get('MessageId') for m in msgs]!r}, expected the one sent "
        f"message"
    )
    assert msgs[0]["Body"] == body, f"the message body came back as {msgs[0]['Body']!r}"
    count = msgs[0]["Attributes"]["ApproximateReceiveCount"]
    assert count == "1", (
        f"ApproximateReceiveCount was {count!r} on the first accepted receive; the refused "
        f"receive must not have delivered the message"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
