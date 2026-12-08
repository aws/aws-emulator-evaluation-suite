"""one-second-call-wait-overrides-twenty-second-queue-wait."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "one-second-call-wait-overrides-twenty-second-queue-wait"
GROUP = "long-polling"
SERVICES = ["sqs"]

_QUEUE_WAIT_S = 20
_CEILING_S = 10


def _gone(fn, code: str):
    """Run the delete ``fn``; only the queue's own not-found code means it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != code:
            raise


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a queue whose receive wait is 20 s, a ReceiveMessage WaitTimeSeconds of 1 returns
    promptly: the empty queue answers empty within 10 s, then the 1 s poll delivers a sent message.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs", config=Config(read_timeout=_QUEUE_WAIT_S + 40))
    name = ctx.unique_name("sim2real-waitoverride-")
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"ReceiveMessageWaitTimeSeconds": str(_QUEUE_WAIT_S)},
        tags={"sim2real": "receive-wait-override"},
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _gone(lambda: sqs.delete_queue(QueueUrl=u),
                                       "AWS.SimpleQueueService.NonExistentQueue"))

    attrs = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["ReceiveMessageWaitTimeSeconds"])["Attributes"]
    assert attrs == {"ReceiveMessageWaitTimeSeconds": str(_QUEUE_WAIT_S)}, (
        f"the queue's receive wait read back as {attrs!r}, expected {_QUEUE_WAIT_S}"
    )

    started = time.monotonic()
    empty = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=1).get("Messages", [])
    elapsed = time.monotonic() - started
    assert empty == [], f"an empty queue returned messages: {empty!r}"
    # elapsed-bound: a poll held for the queue's 20 s wait cannot answer within 10 s, while a
    # 1 s poll leaves 9 s for the round trip, so a slow but correct target still passes.
    assert elapsed < _CEILING_S, (
        f"the 1 s receive on an empty queue took {elapsed:.1f}s, past {_CEILING_S}s, so it "
        f"waited for the queue's {_QUEUE_WAIT_S}s receive wait instead of its own"
    )

    body = f"override-{name[-8:]}"
    sent = sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]
    msgs = []
    for _ in range(5):
        msgs = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=1).get("Messages", [])
        if msgs:
            break
    assert [(m["MessageId"], m["Body"]) for m in msgs] == [(sent, body)], (
        f"a 1 s long poll after the send returned {[m.get('Body') for m in msgs]!r}, "
        f"expected only {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
