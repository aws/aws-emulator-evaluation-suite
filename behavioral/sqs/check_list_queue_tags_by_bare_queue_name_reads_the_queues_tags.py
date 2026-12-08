"""list-queue-tags-by-bare-queue-name-reads-the-queues-tags."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-queue-tags-by-bare-queue-name-reads-the-queues-tags"
GROUP = "queue-addressing"
SERVICES = ["sqs"]

_MISSING = "AWS.SimpleQueueService.NonExistentQueue"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _tags_until(sqs, address: str, want: dict, budget_s: float = 30.0) -> dict:
    """ListQueueTags at ``address`` read until it equals ``want``; raises quoting the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        got = sqs.list_queue_tags(QueueUrl=address).get("Tags", {})
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"tags at {address!r} were {got!r} after {budget_s}s, want {want!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListQueueTags given a queue's bare name, not its URL, reads that queue's tags, follows a tag
    change made through the URL, and still refuses a name no queue carries.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-tagname-")
    created = {"sim2real": "list-queue-tags-by-name", "rack": "east-7"}
    url = sqs.create_queue(QueueName=name, tags=created)["QueueUrl"]

    def _drop_queue(address=url) -> None:
        try:
            sqs.delete_queue(QueueUrl=address)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _MISSING:
                raise

    ctx.on_cleanup(_drop_queue)

    by_url = _tags_until(sqs, url, created)
    _tags_until(sqs, name, by_url)

    sqs.tag_queue(QueueUrl=url, Tags={"rack": "west-2", "bin": "14"})
    changed = {"sim2real": "list-queue-tags-by-name", "rack": "west-2", "bin": "14"}
    _tags_until(sqs, name, changed)

    sqs.untag_queue(QueueUrl=url, TagKeys=["bin"])
    _tags_until(sqs, name, {"sim2real": "list-queue-tags-by-name", "rack": "west-2"})

    got = _refusal(lambda: sqs.list_queue_tags(QueueUrl=name + ".fifo"))
    assert got == (_MISSING, "The specified queue does not exist."), (
        f"a bare name with a .fifo suffix no queue carries was answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
