"""untag-resources-aws-prefixed-key-on-queue-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resources-aws-prefixed-key-on-queue-rejected"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi", "sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by what the runner has left less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a success raises quoting its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"UntagResources should have been refused, it answered {answer!r}")


def _tags_settle(ctx, sqs, url: str, want: dict) -> dict:
    """Poll ListQueueTags to ``want``; raise naming the last answer."""
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        have = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
        if have == want:
            return have
        if time.monotonic() > deadline:
            raise AssertionError(f"ListQueueTags stayed {have!r}, wanted {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResources naming an aws: prefixed key is refused whole, so a legal key in the same
    request stays on the SQS queue; the request without the reserved key removes it.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/quotas-queues.html
    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_UntagResources.html
    """
    rgt = ctx.client("resourcegroupstaggingapi")
    sqs = ctx.client("sqs")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-rgtuntag-"),
        tags={"sim2real": CHECK, "app:owner": "ledger"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    _tags_settle(ctx, sqs, url, {"sim2real": CHECK, "app:owner": "ledger"})

    got = _refused(
        lambda: rgt.untag_resources(ResourceARNList=[arn], TagKeys=["app:owner", "aws:owner"])
    )
    want = ("InvalidParameterException", "The caller isn't allowed to modify system tags.")
    assert got == want, f"untagging 'aws:owner' should be refused with {want!r}, got {got!r}"
    # A later legal write is a barrier: once SQS shows it, the refused request has had its chance.
    added = rgt.tag_resources(ResourceARNList=[arn], Tags={"app:tier": "batch"}).get(
        "FailedResourcesMap", {}
    )
    assert added == {}, f"TagResources of 'app:tier' should fail no entry, got {added!r}"
    barrier = {"sim2real": CHECK, "app:owner": "ledger", "app:tier": "batch"}
    _tags_settle(ctx, sqs, url, barrier)
    kept = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
    assert kept == barrier, (
        f"the refused request must remove nothing, the queue's tags read {kept!r}")

    # The same request without the reserved key is accepted and reaches the queue.
    failed = rgt.untag_resources(ResourceARNList=[arn], TagKeys=["app:owner"]).get(
        "FailedResourcesMap", {}
    )
    assert failed == {}, f"UntagResources of 'app:owner' should fail no entry, got {failed!r}"
    _tags_settle(ctx, sqs, url, {"sim2real": CHECK, "app:tier": "batch"})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
