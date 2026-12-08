"""message-calls-resolve-a-bare-queue-name-given-as-queue-url."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-calls-resolve-a-bare-queue-name-given-as-queue-url"
GROUP = "queue-addressing"
SERVICES = ["sqs"]

_MISSING_CODE = "AWS.SimpleQueueService.NonExistentQueue"
_MISSING_TEXT = "The specified queue does not exist."


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_queue(sqs, url):
    """Delete the queue, treating an already-missing queue as gone."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _MISSING_CODE:
            raise


def _first_message(sqs, address, budget_s=40.0) -> dict:
    """The first message a long poll on ``address`` hands out within the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        batch = sqs.receive_message(
            QueueUrl=address, MaxNumberOfMessages=1, WaitTimeSeconds=2, VisibilityTimeout=60
        ).get("Messages", [])
        if batch:
            return batch[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no message reached {address!r} within {budget_s}s")


def _counts_settle(sqs, url, want, budget_s=60.0) -> dict:
    """Queue depth attributes polled until visible and in-flight counts both equal ``want``."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    deadline = time.monotonic() + budget_s
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        if all(attrs[n] == want for n in names):
            return attrs
        if time.monotonic() > deadline:
            raise AssertionError(f"queue depth never settled at {want!r} in {budget_s}s: {attrs!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A caller's own queue name given as QueueUrl sends, receives and deletes on that queue as its
    URL does, so the URL's depth reads empty after; a name no queue has is refused as missing.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-msgaddr-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))

    sent = sqs.send_message(QueueUrl=name, MessageBody="addressed-by-name")
    via_url = _first_message(sqs, url)
    assert (via_url["MessageId"], via_url["Body"]) == (sent["MessageId"], "addressed-by-name"), (
        f"the send by name should arrive on the URL's queue: sent {sent['MessageId']!r}, "
        f"received {via_url!r}"
    )
    sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=via_url["ReceiptHandle"], VisibilityTimeout=0
    )

    via_name = _first_message(sqs, name)
    assert via_name["MessageId"] == sent["MessageId"], (
        f"a receive by name should hand out the same message {sent['MessageId']!r}: got {via_name!r}"
    )
    sqs.delete_message(QueueUrl=name, ReceiptHandle=via_name["ReceiptHandle"])
    _counts_settle(sqs, url, "0")

    absent = name + "-never-made"
    got = _refusal(lambda: sqs.send_message(QueueUrl=absent, MessageBody="stray"))
    assert got == (_MISSING_CODE, _MISSING_TEXT), (
        f"SendMessage given a name no queue has: expected {(_MISSING_CODE, _MISSING_TEXT)!r}, "
        f"got {got!r}"
    )
    after = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    assert after.get("Messages", []) == [], (
        f"the refused send must not land on this queue: {after.get('Messages')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
