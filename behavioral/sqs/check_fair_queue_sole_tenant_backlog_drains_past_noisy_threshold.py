"""fair-queue-sole-tenant-backlog-drains-past-noisy-threshold."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fair-queue-sole-tenant-backlog-drains-past-noisy-threshold"
GROUP = "fair-queues"
SERVICES = ["sqs"]

_TENANT = "tenant-heavy"
_COUNT = 40  # above the 30 in-flight messages at which one tenant can be judged noisy
_MAX_RECEIVES = 25


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _counters(sqs, url) -> tuple[str, str]:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a standard queue whose whole backlog belongs to one MessageGroupId, receives keep
    delivering that tenant's messages while dozens of its messages are in flight: with no
    other tenant waiting, a tenant over the noisy threshold is neither dropped nor withheld.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-fair-queues-detailed.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fairsole-")
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"VisibilityTimeout": "300"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    bodies = {f"heavy-{i:02d}" for i in range(_COUNT)}
    ordered = sorted(bodies)
    for start in range(0, _COUNT, 10):
        sent = sqs.send_message_batch(
            QueueUrl=url,
            Entries=[
                {"Id": f"e{j}", "MessageBody": body, "MessageGroupId": _TENANT}
                for j, body in enumerate(ordered[start:start + 10])
            ],
        )
        assert not sent.get("Failed"), f"SendMessageBatch refused entries: {sent.get('Failed')!r}"
        assert len(sent.get("Successful", [])) == 10, (
            f"SendMessageBatch accepted {len(sent.get('Successful', []))} of 10 entries"
        )

    # Every message stays in flight (300 s visibility), so the tenant's in-flight count keeps
    # climbing past the threshold while the remaining backlog is still requested.
    received: dict[str, str | None] = {}
    receives = 0
    while len(received) < _COUNT and receives < _MAX_RECEIVES:
        receives += 1
        page = sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=10,
            WaitTimeSeconds=2,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", [])
        for m in page:
            assert m["Body"] not in received, (
                f"message {m['Body']!r} was delivered twice while still inside its visibility timeout"
            )
            received[m["Body"]] = m.get("Attributes", {}).get("MessageGroupId")

    assert set(received) == bodies, (
        f"after {receives} receives the sole tenant's backlog delivered {len(received)} of "
        f"{_COUNT} messages; missing {sorted(bodies - set(received))!r}"
    )
    groups = set(received.values())
    assert groups == {_TENANT}, f"received messages carried MessageGroupId values {groups!r}"

    deadline = time.monotonic() + min(60.0, ctx.time_left() - 20)
    counters = _counters(sqs, url)
    while counters != ("0", str(_COUNT)) and time.monotonic() < deadline:
        time.sleep(2)
        counters = _counters(sqs, url)
    assert counters == ("0", str(_COUNT)), (
        f"(visible, in flight) counters read {counters!r}; expected ('0', '{_COUNT}') with the "
        f"whole backlog received and none deleted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
