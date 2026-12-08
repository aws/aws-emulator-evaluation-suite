"""bare-queue-name-of-a-deleted-queue-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bare-queue-name-of-a-deleted-queue-rejected"
GROUP = "queue-addressing"
SERVICES = ["sqs"]

_MISSING = "AWS.SimpleQueueService.NonExistentQueue"
_GONE = (_MISSING, "The specified queue does not exist.")


def _refused_eventually(fn, budget_s: float = 90.0) -> tuple[str, str]:
    """Repeat ``fn`` until it is refused (a delete settles); raises if it keeps succeeding."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted queue still accepted calls by name after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bare queue name addresses its live queue, and once the queue is deleted SendMessage,
    ListQueueTags and GetQueueUrl by that name and ReceiveMessage at its URL are each refused
    with NonExistentQueue.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-goneq-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "deleted-bare-name"})["QueueUrl"]

    def _drop_queue(address=url) -> None:
        try:
            sqs.delete_queue(QueueUrl=address)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _MISSING:
                raise

    ctx.on_cleanup(_drop_queue)

    sent = sqs.send_message(QueueUrl=name, MessageBody="ticket 88 by name")["MessageId"]
    deadline = time.monotonic() + 40
    msgs: list = []
    while not msgs:
        msgs = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=2).get("Messages", [])
        assert msgs or time.monotonic() < deadline, "the message sent by name never reached the URL"
    assert (msgs[0]["MessageId"], msgs[0]["Body"]) == (sent, "ticket 88 by name"), (
        f"the URL received {msgs[0]['MessageId']!r} {msgs[0]['Body']!r}, sent {sent!r}"
    )

    tags_deadline = time.monotonic() + 30
    live_tags = sqs.list_queue_tags(QueueUrl=name).get("Tags", {})
    while live_tags != {"sim2real": "deleted-bare-name"}:
        assert time.monotonic() < tags_deadline, f"ListQueueTags by the live name read {live_tags!r}"
        time.sleep(1)
        live_tags = sqs.list_queue_tags(QueueUrl=name).get("Tags", {})
    resolved = sqs.get_queue_url(QueueName=name)["QueueUrl"]
    assert resolved == url, f"GetQueueUrl for the live queue's name returned {resolved!r}, not {url!r}"

    sqs.delete_queue(QueueUrl=url)
    got = _refused_eventually(lambda: sqs.send_message(QueueUrl=name, MessageBody="after delete"))
    assert got == _GONE, f"SendMessage by the deleted queue's name was answered {got!r}"

    got = _refused_eventually(lambda: sqs.list_queue_tags(QueueUrl=name))
    assert got == _GONE, f"ListQueueTags by the deleted queue's name was answered {got!r}"
    got = _refused_eventually(lambda: sqs.get_queue_url(QueueName=name))
    assert got == _GONE, f"GetQueueUrl for the deleted queue's name was answered {got!r}"
    got = _refused_eventually(lambda: sqs.receive_message(QueueUrl=url, WaitTimeSeconds=0))
    assert got == _GONE, f"ReceiveMessage at the deleted queue's URL was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
