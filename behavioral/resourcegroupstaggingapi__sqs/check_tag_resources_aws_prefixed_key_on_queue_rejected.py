"""tag-resources-aws-prefixed-key-on-queue-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-aws-prefixed-key-on-queue-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"TagResources was expected to be refused but answered {got!r}")


def _applied(rgt, arn: str, tag_map: dict) -> dict:
    """TagResources on the one queue; return its FailedResourcesMap."""
    return rgt.tag_resources(ResourceARNList=[arn], Tags=tag_map).get("FailedResourcesMap", {})


def _queue_tags_reach(ctx, sqs, url: str, want: dict) -> dict:
    """Poll ListQueueTags until it equals ``want``; raise quoting the last answer."""
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        have = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
        if have == want:
            return have
        if time.monotonic() > deadline:
            raise AssertionError(f"ListQueueTags read {have!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources refuses a tag key under the reserved aws: prefix on an SQS queue and the
    queue's own tags never gain it, while a legal colon-bearing key is applied to the queue.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/quotas-queues.html
    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    rgt = ctx.client("resourcegroupstaggingapi")
    sqs = ctx.client("sqs")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-rgtres-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]

    # Positive control: the legal neighbour key, colon and all, reaches the queue's own tags.
    legal = _applied(rgt, arn, {"app:team": "billing"})
    assert legal == {}, f"TagResources with the key 'app:team' should apply, got {legal!r}"
    _queue_tags_reach(ctx, sqs, url, {"sim2real": CHECK, "app:team": "billing"})

    refused = _refusal(
        lambda: rgt.tag_resources(ResourceARNList=[arn], Tags={"aws:team": "billing"})
    )
    want = ("InvalidParameterException", "The caller isn't allowed to modify system tags.")
    assert refused == want, f"the key 'aws:team' should be refused with {want!r}, got {refused!r}"

    # A legal write after the refusal is the barrier: once it shows, the refused key never will.
    later = _applied(rgt, arn, {"app:stage": "test"})
    assert later == {}, f"TagResources after the refusal should apply, got {later!r}"
    final = _queue_tags_reach(
        ctx, sqs, url, {"sim2real": CHECK, "app:team": "billing", "app:stage": "test"}
    )
    assert "aws:team" not in final, f"the refused key reached the queue's tags: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
