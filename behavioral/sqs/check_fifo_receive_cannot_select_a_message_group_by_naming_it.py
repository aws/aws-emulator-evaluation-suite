"""fifo-receive-cannot-select-a-message-group-by-naming-it."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-receive-cannot-select-a-message-group-by-naming-it"
GROUP = "fifo-ordering"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive_naming(sqs, url: str, group: str, sent_bodies: list, **kw) -> list:
    """One ReceiveMessage whose JSON body also carries ``MessageGroupId: group``."""

    def add_group(params, **_):
        body = json.loads(params["body"] or b"{}")
        body["MessageGroupId"] = group
        params["body"] = json.dumps(body).encode()
        sent_bodies.append(body)

    hook_id = f"name-group-{uuid.uuid4().hex}"
    sqs.meta.events.register("before-call.sqs.ReceiveMessage", add_group, unique_id=hook_id)
    try:
        return sqs.receive_message(
            QueueUrl=url, MessageSystemAttributeNames=["MessageGroupId"], **kw
        ).get("Messages", [])
    finally:
        sqs.meta.events.unregister("before-call.sqs.ReceiveMessage", unique_id=hook_id)


def _until_some(fetch, budget_s: float) -> list:
    """Repeat ``fetch`` (a long poll) until it returns messages; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = fetch()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"no message was received within {budget_s:.0f}s")


def _groups(msgs: list) -> list:
    return [(m["Body"], m["Attributes"]["MessageGroupId"]) for m in msgs]


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO ReceiveMessage that names a message group is not filtered to it: it returns another
    group's head, and the named group's next message stays withheld while its head is in flight.

    Reference: https://repost.aws/knowledge-center/sqs-fifo-messages-not-returned
    """
    sqs = ctx.client("sqs")
    left = ctx.time_left()
    left = 240.0 if left is None else left
    budget = max(10.0, min(60.0, left / 4))

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-fifo-pick-") + ".fifo",
        # Long enough that a received message leaves flight only through its delete.
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "600"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert url.rstrip("/").endswith(".fifo"), f"CreateQueue returned a URL {url!r} not naming a .fifo queue"

    run_id = uuid.uuid4().hex[:10]
    first, second, other = f"first-{run_id}", f"second-{run_id}", f"other-{run_id}"
    for body, grp in ((first, "alpha"), (second, "alpha")):
        sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId=grp,
                         MessageDeduplicationId=body)

    sent: list = []
    # Only group alpha holds messages; a receive naming beta still gets alpha's head.
    got = _until_some(lambda: _receive_naming(sqs, url, "beta", sent, MaxNumberOfMessages=1,
                                              WaitTimeSeconds=5), budget)
    assert _groups(got) == [(first, "alpha")], (
        f"a receive naming group 'beta' on a queue holding only group alpha returned "
        f"{_groups(got)!r}, expected alpha's head {first!r}"
    )
    head_handle = got[0]["ReceiptHandle"]

    sqs.send_message(QueueUrl=url, MessageBody=other, MessageGroupId="beta",
                     MessageDeduplicationId=other)
    # alpha's head is in flight, so naming alpha cannot release its next message.
    got = _until_some(lambda: _receive_naming(sqs, url, "alpha", sent, MaxNumberOfMessages=10,
                                              WaitTimeSeconds=5), budget)
    assert _groups(got) == [(other, "beta")], (
        f"a receive naming group 'alpha' while alpha's head was in flight returned "
        f"{_groups(got)!r}, expected only beta's head {other!r}"
    )
    named = [b.get("MessageGroupId") for b in sent]
    assert named[0] == "beta" and named[-1] == "alpha", (
        f"the receive requests did not carry the named groups: {sent!r}"
    )

    # Releasing alpha's head serves its next message to a plain receive.
    sqs.delete_message(QueueUrl=url, ReceiptHandle=head_handle)
    got = _until_some(lambda: sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
        MessageSystemAttributeNames=["MessageGroupId"],
    ).get("Messages", []), budget)
    assert _groups(got) == [(second, "alpha")], (
        f"after deleting alpha's head a receive returned {_groups(got)!r}, expected alpha's "
        f"next message {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
