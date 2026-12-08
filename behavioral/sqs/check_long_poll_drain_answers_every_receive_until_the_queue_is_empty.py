"""long-poll-drain-answers-every-receive-until-the-queue-is-empty."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "long-poll-drain-answers-every-receive-until-the-queue-is-empty"
GROUP = "polling"
SERVICES = ["sqs"]

_BACKLOG = 6
_LONG_WAIT_S = 20
_CLOSING_WAIT_S = 2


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A long poll queries every server, so while visible messages remain each one-message receive
    returns one; draining a backlog takes exactly one receive per message, and only a drained
    queue answers empty.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-lpdrain-")
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"VisibilityTimeout": "120"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))

    bodies = [f"backlog-item-{i}-of-{_BACKLOG}" for i in range(_BACKLOG)]
    sent = sqs.send_message_batch(
        QueueUrl=url,
        Entries=[{"Id": f"item{i}", "MessageBody": b} for i, b in enumerate(bodies)],
    )
    assert not sent.get("Failed"), f"the backlog batch had refused entries: {sent.get('Failed')!r}"
    sent_ids = {e["MessageId"] for e in sent["Successful"]}
    assert len(sent_ids) == _BACKLOG, f"expected {_BACKLOG} distinct message ids, got {len(sent_ids)}"

    received: dict[str, str] = {}
    for attempt in range(_BACKLOG):
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=_LONG_WAIT_S
        ).get("Messages", [])
        assert len(got) == 1, (
            f"long-poll receive {attempt + 1} of {_BACKLOG} returned {len(got)} message(s) with "
            f"{_BACKLOG - attempt} still visible; a long poll answers with a message while one remains"
        )
        msg = got[0]
        assert msg["MessageId"] not in received, (
            f"receive {attempt + 1} returned a message already received and deleted: body {msg['Body']!r}"
        )
        received[msg["MessageId"]] = msg["Body"]
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])

    assert set(received) == sent_ids, (
        f"the drain received {len(received)} ids, {len(set(received) & sent_ids)} of them sent ones; "
        f"expected exactly the {_BACKLOG} sent"
    )
    assert sorted(received.values()) == sorted(bodies), (
        f"drained bodies {sorted(received.values())!r} differ from sent {sorted(bodies)!r}"
    )

    closing = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=_CLOSING_WAIT_S
    ).get("Messages", [])
    assert closing == [], (
        f"the drained queue still returned {[m['Body'] for m in closing]!r} after every message was deleted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
