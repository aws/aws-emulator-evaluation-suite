"""account-relative-queue-path-sends-receives-and-deletes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-relative-queue-path-sends-receives-and-deletes"
GROUP = "queue-addressing"
SERVICES = ["sqs"]


def _collect(sqs, address: str, count: int, budget_s: float = 40.0) -> list[dict]:
    """Messages received at ``address`` until ``count`` distinct ones arrived; raises otherwise."""
    deadline = time.monotonic() + budget_s
    seen: dict[str, dict] = {}
    while len(seen) < count:
        reply = sqs.receive_message(QueueUrl=address, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                    VisibilityTimeout=60)
        for msg in reply.get("Messages", []):
            seen[msg["MessageId"]] = msg
        if len(seen) < count and time.monotonic() > deadline:
            raise AssertionError(f"{len(seen)} of {count} messages arrived at {address!r}")
    return list(seen.values())


def _depth_until_empty(sqs, url: str, budget_s: float = 60.0) -> dict:
    """Queue depth counters read until visible and in-flight are both 0; raises with the last."""
    deadline = time.monotonic() + budget_s
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        if all(attrs[n] == "0" for n in names):
            return attrs
        if time.monotonic() > deadline:
            raise AssertionError(f"queue still holds messages after {budget_s}s: {attrs!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A QueueUrl of just "<account>/<name>", with or without a leading slash, addresses the queue:
    sends land in it, receives read from it and its receipt handles delete those messages.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-relpath-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "relative-queue-path"})["QueueUrl"]

    def _drop_queue(address=url) -> None:
        try:
            sqs.delete_queue(QueueUrl=address)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    ctx.on_cleanup(_drop_queue)

    relative = f"{ctx.account}/{name}"
    rooted = f"/{ctx.account}/{name}"
    sent = {
        sqs.send_message(QueueUrl=relative, MessageBody="crate 31 via relative path")["MessageId"],
        sqs.send_message(QueueUrl=rooted, MessageBody="crate 32 via rooted path")["MessageId"],
    }

    received = _collect(sqs, relative, 2)
    got = {m["MessageId"]: m["Body"] for m in received}
    assert set(got) == sent, f"received ids {sorted(got)!r} differ from the sent ids {sorted(sent)!r}"
    assert sorted(got.values()) == ["crate 31 via relative path", "crate 32 via rooted path"], (
        f"bodies received through the relative path: {sorted(got.values())!r}"
    )

    for msg in received:
        sqs.delete_message(QueueUrl=rooted, ReceiptHandle=msg["ReceiptHandle"])

    attrs = _depth_until_empty(sqs, url)
    assert attrs["ApproximateNumberOfMessagesNotVisible"] == "0", (
        f"deletes through the rooted path left in-flight messages: {attrs!r}"
    )
    arn = sqs.get_queue_attributes(QueueUrl=relative, AttributeNames=["QueueArn"])["Attributes"]
    want = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    assert arn == want, f"the relative path read queue {arn!r}, the URL reads {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
