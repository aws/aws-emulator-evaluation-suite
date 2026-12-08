"""tag-calls-resolve-a-bare-queue-name-given-as-queue-url."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-calls-resolve-a-bare-queue-name-given-as-queue-url"
GROUP = "queue-addressing"
SERVICES = ["sqs"]

_MISSING_CODE = "AWS.SimpleQueueService.NonExistentQueue"
_MISSING_TEXT = "The specified queue does not exist."


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_queue(sqs, url):
    """Delete the queue, treating an already-missing queue as gone."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _MISSING_CODE:
            raise


def _tags_when(sqs, address, ready, budget_s=60.0) -> dict:
    """ListQueueTags on ``address`` until ``ready(tags)`` holds; the matching read is returned."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = sqs.list_queue_tags(QueueUrl=address).get("Tags", {})
        if ready(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"tags on {address!r} never converged within {budget_s}s: {seen!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A caller's own queue name given as QueueUrl addresses that queue for ListQueueTags, TagQueue
    and UntagQueue, as its resolved URL does; a name no queue has is refused as missing.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-tagaddr-")
    created = sqs.create_queue(
        QueueName=name, tags={"sim2real": CHECK, "owner-team": "harbour"}
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=created: _drop_queue(sqs, u))

    url = sqs.get_queue_url(QueueName=name)["QueueUrl"]
    assert url == created, f"GetQueueUrl({name!r}) gave {url!r}; CreateQueue gave {created!r}"
    assert url != name and url.endswith("/" + name), f"the resolved URL {url!r} must end in /{name}"

    by_url = _tags_when(sqs, url, lambda t: t.get("owner-team") == "harbour")
    assert by_url == {"sim2real": CHECK, "owner-team": "harbour"}, (
        f"ListQueueTags on the resolved URL returned {by_url!r}"
    )
    by_name = _tags_when(sqs, name, lambda t: t.get("owner-team") == "harbour")
    assert by_name == by_url, f"ListQueueTags by name returned {by_name!r}; by URL {by_url!r}"

    # Writes through the name land on the queue the URL addresses.
    sqs.tag_queue(QueueUrl=name, Tags={"probe-step": "via-name"})
    seen = _tags_when(sqs, url, lambda t: t.get("probe-step") == "via-name")
    assert seen == {"sim2real": CHECK, "owner-team": "harbour", "probe-step": "via-name"}, (
        f"TagQueue by name should add probe-step on the URL's queue: tags are {seen!r}"
    )
    sqs.untag_queue(QueueUrl=name, TagKeys=["owner-team"])
    seen = _tags_when(sqs, url, lambda t: "owner-team" not in t)
    assert seen == {"sim2real": CHECK, "probe-step": "via-name"}, (
        f"UntagQueue by name should drop owner-team on the URL's queue: tags are {seen!r}"
    )

    absent = name + "-never-made"
    for label, call in (
        ("ListQueueTags", lambda: sqs.list_queue_tags(QueueUrl=absent)),
        ("TagQueue", lambda: sqs.tag_queue(QueueUrl=absent, Tags={"probe-step": "stray"})),
    ):
        got = _refusal(call)
        assert got == (_MISSING_CODE, _MISSING_TEXT), (
            f"{label} given a name no queue has: expected {(_MISSING_CODE, _MISSING_TEXT)!r}, "
            f"got {got!r}"
        )
    final = _tags_when(sqs, url, lambda t: True)
    assert final == {"sim2real": CHECK, "probe-step": "via-name"}, (
        f"a refused TagQueue on a missing name must not touch this queue: tags are {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
