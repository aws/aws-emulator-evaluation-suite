"""tag-keys-differing-only-in-case-are-distinct-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-keys-differing-only-in-case-are-distinct-tags"
GROUP = "tagging"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_become(sqs, url, want: dict, ctx) -> dict:
    """Poll ListQueueTags until it equals ``want``; raise quoting the last read otherwise."""
    deadline = time.monotonic() + min(60.0, max(5.0, (ctx.time_left() or 60.0) - 10.0))
    while True:
        got = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"queue tags never became {want!r}; last read {got!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Queue tag keys are case-sensitive: keys differing only in case coexist, untagging one
    leaves the others, and only an identical key overwrites a value.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-tags.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-tagcase-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    sqs.tag_queue(QueueUrl=url, Tags={"Stage": "title", "stage": "lower", "STAGE": "upper"})
    _tags_become(
        sqs, url, {"sim2real": CHECK, "Stage": "title", "stage": "lower", "STAGE": "upper"}, ctx
    )

    sqs.untag_queue(QueueUrl=url, TagKeys=["stage"])
    _tags_become(sqs, url, {"sim2real": CHECK, "Stage": "title", "STAGE": "upper"}, ctx)

    sqs.tag_queue(QueueUrl=url, Tags={"Stage": "replaced"})
    final = _tags_become(sqs, url, {"sim2real": CHECK, "Stage": "replaced", "STAGE": "upper"}, ctx)
    assert final["STAGE"] == "upper", (
        f"overwriting 'Stage' changed the differently cased 'STAGE' to {final['STAGE']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
