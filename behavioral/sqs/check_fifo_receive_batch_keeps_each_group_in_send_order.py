"""fifo-receive-batch-keeps-each-group-in-send-order."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-receive-batch-keeps-each-group-in-send-order"
GROUP = "fifo-ordering"
SERVICES = ["sqs"]

_PER_GROUP = 5


def _drop_queue(sqs, url):
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Every ReceiveMessage batch from a FIFO queue lists each message group's messages as the next
    unseen run of that group's send order, at least one batch returns several messages of one group,
    and each group's sequence numbers, the ones SendMessage returned, rise strictly across the drain.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-understanding-logic.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fifobatch-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "VisibilityTimeout": "60"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _drop_queue(sqs, u))

    # Interleave two groups on the way in: amber-0, cobalt-0, amber-1, cobalt-1, ...
    order = {"amber": [], "cobalt": []}
    sent_seq = {}
    for i in range(_PER_GROUP):
        for group in ("amber", "cobalt"):
            body = f"{group}-{i}"
            sent_seq[body] = int(sqs.send_message(
                QueueUrl=url, MessageBody=body, MessageGroupId=group,
                MessageDeduplicationId=f"{group}{i}",
            )["SequenceNumber"])
            order[group].append(body)

    seen = {"amber": [], "cobalt": []}
    seq_seen = {"amber": [], "cobalt": []}
    longest_run = 0
    batches = []
    deadline = time.monotonic() + 90
    while len(seen["amber"]) + len(seen["cobalt"]) < 2 * _PER_GROUP:
        assert time.monotonic() < deadline, f"drained only {seen!r} of {order!r} within 90 s"
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["MessageGroupId", "SequenceNumber"],
        ).get("Messages", [])
        if not msgs:
            continue
        batch = [(m["Attributes"]["MessageGroupId"], m["Body"], int(m["Attributes"]["SequenceNumber"]))
                 for m in msgs]
        batches.append([b for _, b, _ in batch])
        for group in ("amber", "cobalt"):
            in_batch = [(b, s) for g, b, s in batch if g == group]
            bodies = [b for b, _ in in_batch]
            start = len(seen[group])
            expected = order[group][start:start + len(bodies)]
            assert bodies == expected, (
                f"group {group!r} in one batch came as {bodies!r}; after {seen[group]!r} the next "
                f"run of its send order is {expected!r}"
            )
            for b, s in in_batch:
                assert s == sent_seq[b], (
                    f"{b!r} was received with sequence number {s}, SendMessage returned {sent_seq[b]}"
                )
            seq_seen[group].extend(s for _, s in in_batch)
            longest_run = max(longest_run, len(bodies))
            seen[group].extend(bodies)
        for m in msgs:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])

    assert seen == order, f"received per group {seen!r}, sent {order!r} (batches {batches!r})"
    assert longest_run >= 2, f"no batch carried two messages of one group: {batches!r}"
    for group, seqs in seq_seen.items():
        assert all(a < b for a, b in zip(seqs, seqs[1:])), (
            f"group {group!r} sequence numbers across the drain do not rise strictly: {seqs!r}"
        )

    # The approximate counters converge after the deletes; poll them to zero.
    empty = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    deadline = time.monotonic() + 90
    while True:
        counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=sorted(empty))["Attributes"]
        if counts == empty:
            break
        assert time.monotonic() < deadline, f"after every delete the queue still reports {counts!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
