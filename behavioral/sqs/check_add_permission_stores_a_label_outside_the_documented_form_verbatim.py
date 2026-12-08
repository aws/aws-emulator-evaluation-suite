"""add-permission-stores-a-label-outside-the-documented-form-verbatim."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-stores-a-label-outside-the-documented-form-verbatim"
GROUP = "permissions"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"

# Outside the documented form: a period, and one character past 80.
_DOTTED = "Perm.with.dots"
_LONG = ("Perm-" + "ab_9" * 20)[:80] + "Z"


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


def _sids(sqs, url) -> dict:
    """Statement Sid -> Action of the queue's current access policy (empty when it has none)."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get("Attributes", {})
    if "Policy" not in attrs:
        return {}
    return {s["Sid"]: s["Action"] for s in json.loads(attrs["Policy"])["Statement"]}


def _policy_becomes(sqs, url, want: dict, ctx) -> dict:
    """Poll the queue policy's Sid -> Action map until it equals ``want``; raise otherwise."""
    deadline = time.monotonic() + min(60.0, max(5.0, (ctx.time_left() or 60.0) - 10.0))
    while True:
        got = _sids(sqs, url)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"policy statements never became {want!r}; last read {got!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddPermission accepts an 81-character label and one holding periods, stores each as its
    statement's Sid unchanged, and RemovePermission by that exact label removes the statement.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-permlabel-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    assert len(_LONG) == 81, f"long label fixture is {len(_LONG)} characters, expected 81"

    sqs.add_permission(QueueUrl=url, Label=_DOTTED, AWSAccountIds=[ctx.account],
                       Actions=["ReceiveMessage"])
    sqs.add_permission(QueueUrl=url, Label=_LONG, AWSAccountIds=[ctx.account],
                       Actions=["SendMessage"])
    _policy_becomes(sqs, url, {_DOTTED: "SQS:ReceiveMessage", _LONG: "SQS:SendMessage"}, ctx)

    sqs.remove_permission(QueueUrl=url, Label=_DOTTED)
    _policy_becomes(sqs, url, {_LONG: "SQS:SendMessage"}, ctx)

    sqs.remove_permission(QueueUrl=url, Label=_LONG)
    _policy_becomes(sqs, url, {}, ctx)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
