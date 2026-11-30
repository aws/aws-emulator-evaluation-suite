"""tag-resources-batch-naming-a-missing-queue-rejected-for-that-arn-only."""

from __future__ import annotations

import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-batch-naming-a-missing-queue-rejected-for-that-arn-only"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi", "sqs"]

_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_NO_QUEUE_MSG = "The specified queue does not exist."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded, expected a refusal: {got!r}")


def _tags_become(sqs, url: str, want: dict, budget_s: float = 60) -> dict:
    """Poll ListQueueTags until it equals ``want``; raise naming the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        have = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
        if have == want:
            return have
        if time.monotonic() > deadline:
            raise AssertionError(f"ListQueueTags stayed {have!r}, expected {want!r}")
        time.sleep(2)


def _failures(resp: dict) -> dict:
    return {
        arn: (f["StatusCode"], f["ErrorCode"], f["ErrorMessage"])
        for arn, f in resp["FailedResourcesMap"].items()
    }


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A TagResources or UntagResources batch naming a live queue and a queue that does not exist
    fails only the missing queue's entry and applies the change to the live queue's own tags.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_TagResources.html
    """
    rgt = ctx.client("resourcegroupstaggingapi")
    sqs = ctx.client("sqs")

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-rgtbatch-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _NO_QUEUE))
    live_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    ghost = ctx.unique_name("sim2real-xsvc-rgtghost-")
    ghost_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{ghost}"
    team = f"team-{os.urandom(4).hex()}"

    tagged = rgt.tag_resources(ResourceARNList=[live_arn, ghost_arn], Tags={"owner": team})
    assert _failures(tagged) == {ghost_arn: (400, _NO_QUEUE, _NO_QUEUE_MSG)}, (
        f"TagResources failed entries were {_failures(tagged)!r}; only the missing queue may fail"
    )
    _tags_become(sqs, url, {"sim2real": CHECK, "owner": team})

    got = _refusal(lambda: sqs.get_queue_url(QueueName=ghost))
    assert got == (_NO_QUEUE, _NO_QUEUE_MSG), (
        f"the missing queue answered GetQueueUrl with {got!r} after the tag batch"
    )

    untagged = rgt.untag_resources(ResourceARNList=[live_arn, ghost_arn], TagKeys=["owner"])
    assert _failures(untagged) == {ghost_arn: (400, _NO_QUEUE, _NO_QUEUE_MSG)}, (
        f"UntagResources failed entries were {_failures(untagged)!r}; "
        "only the missing queue may fail"
    )
    _tags_become(sqs, url, {"sim2real": CHECK})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
