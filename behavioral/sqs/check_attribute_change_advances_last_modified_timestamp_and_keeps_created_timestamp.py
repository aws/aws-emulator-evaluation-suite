"""attribute-change-advances-last-modified-timestamp-and-keeps-created-timestamp."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-change-advances-last-modified-timestamp-and-keeps-created-timestamp"
GROUP = "queue-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_STAMPS = ["CreatedTimestamp", "LastModifiedTimestamp", "VisibilityTimeout"]
# Allowance for the runner's clock against the service's, on top of the whole-second resolution.
_SKEW_S = 5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the queue's own not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stamps(sqs, url: str) -> dict:
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=_STAMPS)["Attributes"]


def _epoch(attrs: dict, name: str) -> int:
    value = attrs[name]
    assert isinstance(value, str) and value.isdigit(), f"{name} read {value!r}, expected epoch seconds"
    return int(value)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreatedTimestamp is the creation second on the live clock and never moves, while an attribute
    change advances LastModifiedTimestamp to the second of that change.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_GetQueueAttributes.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-qstamps-")
    before_create = int(time.time())
    url = sqs.create_queue(
        QueueName=name, Attributes={"VisibilityTimeout": "30"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    after_create = int(time.time()) + 1
    assert url.endswith(f"/{ctx.account}/{name}"), (
        f"CreateQueue answered a URL of {len(url)} characters that does not end in the queue path"
    )

    first = _stamps(sqs, url)
    created = _epoch(first, "CreatedTimestamp")
    modified = _epoch(first, "LastModifiedTimestamp")
    assert before_create - _SKEW_S <= created <= after_create + _SKEW_S, (
        f"CreatedTimestamp {created} is not the creation second, between {before_create} and "
        f"{after_create} on the live clock"
    )
    assert modified >= created, f"a new queue reads LastModifiedTimestamp {modified} before CreatedTimestamp {created}"

    # The stamps have whole-second resolution: let the creation second pass on the runner's clock.
    while int(time.time()) <= after_create + 1:
        time.sleep(0.5)

    before_set = int(time.time())
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"VisibilityTimeout": "45"})
    after_set = int(time.time()) + 1

    deadline = time.monotonic() + 60
    later = _stamps(sqs, url)
    while (later["VisibilityTimeout"] != "45" or _epoch(later, "LastModifiedTimestamp") <= modified) and (
        time.monotonic() < deadline
    ):
        time.sleep(2)
        later = _stamps(sqs, url)
    assert later["VisibilityTimeout"] == "45", f"VisibilityTimeout read {later['VisibilityTimeout']!r}, expected '45'"
    advanced = _epoch(later, "LastModifiedTimestamp")
    assert advanced > modified, (
        f"LastModifiedTimestamp stayed {advanced} after the attribute change; it read {modified} before it"
    )
    assert before_set - _SKEW_S <= advanced <= after_set + _SKEW_S, (
        f"LastModifiedTimestamp {advanced} is not the second of the change, between {before_set} and "
        f"{after_set} on the live clock"
    )
    kept = _epoch(later, "CreatedTimestamp")
    assert kept == created, f"CreatedTimestamp moved from {created} to {kept} on an attribute change"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
