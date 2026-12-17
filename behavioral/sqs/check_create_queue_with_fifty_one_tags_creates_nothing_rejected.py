"""create-queue-with-fifty-one-tags-creates-nothing-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-with-fifty-one-tags-creates-nothing-rejected"
GROUP = "tagging"
SERVICES = ["sqs"]

_LIMIT = 50
_MISSING_CODE = "AWS.SimpleQueueService.NonExistentQueue"
_MISSING_MSG = "The specified queue does not exist."


def _refusal(fn) -> dict:
    """The Error dict of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tag_set(count: int) -> dict[str, str]:
    tagset = {f"k{i:02d}": f"v{i:02d}" for i in range(count - 1)}
    tagset["sim2real"] = CHECK
    return tagset


def _delete(sqs, url: str):
    def undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise
    return undo


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateQueue accepts 50 tags and refuses 51 without creating the queue or reserving its name;
    the refused name then creates with 50 tags.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-queue-tags.html
    """
    sqs = ctx.client("sqs")

    at_limit = ctx.unique_name("sim2real-behav-tag50-")
    url = sqs.create_queue(QueueName=at_limit, tags=_tag_set(_LIMIT))["QueueUrl"]
    ctx.on_cleanup(_delete(sqs, url))
    listed = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
    assert listed == _tag_set(_LIMIT), (
        f"positive control: a queue created with {_LIMIT} tags lists {len(listed)} tags"
    )

    over = ctx.unique_name("sim2real-behav-tag51-")
    try:
        made = sqs.create_queue(QueueName=over, tags=_tag_set(_LIMIT + 1))
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        ctx.on_cleanup(_delete(sqs, made["QueueUrl"]))
        raise AssertionError(f"CreateQueue with {_LIMIT + 1} tags succeeded: {made!r}")
    want = ("InvalidParameterValue", f"Too many tags added for queue {over}.")
    assert (err.get("Code"), err.get("Message")) == want, (
        f"CreateQueue with {_LIMIT + 1} tags gave {err!r}"
    )

    missing = _refusal(lambda: sqs.get_queue_url(QueueName=over))
    assert (missing.get("Code"), missing.get("Message")) == (_MISSING_CODE, _MISSING_MSG), (
        f"GetQueueUrl of the refused name gave {missing!r}"
    )

    retry = sqs.create_queue(QueueName=over, tags=_tag_set(_LIMIT))["QueueUrl"]
    ctx.on_cleanup(_delete(sqs, retry))
    assert sqs.get_queue_url(QueueName=over)["QueueUrl"] == retry, (
        "GetQueueUrl of the re-created name does not return the URL CreateQueue answered"
    )
    retagged = sqs.list_queue_tags(QueueUrl=retry).get("Tags", {})
    assert retagged == _tag_set(_LIMIT), (
        f"the name created after the refusal lists {len(retagged)} tags, expected {_LIMIT}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
