"""remove-permission-label-in-another-case-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-permission-label-in-another-case-rejected"
GROUP = "permissions"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_LABEL = "QueueSendGrant"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("RemovePermission with a differently cased label was accepted")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RemovePermission matches a label case-sensitively: the label in lower or upper case is
    refused as not found and the statement stays, while the exact label removes it.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-permcase-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    sqs.add_permission(QueueUrl=url, Label=_LABEL, AWSAccountIds=[ctx.account],
                       Actions=["SendMessage"])
    _policy_becomes(sqs, url, {_LABEL: "SQS:SendMessage"}, ctx)

    for variant in (_LABEL.lower(), _LABEL.upper()):
        got = _refusal(lambda v=variant: sqs.remove_permission(QueueUrl=url, Label=v))
        expected = (
            "InvalidParameterValue",
            f"Value {variant} for parameter Label is invalid. "
            "Reason: can't find label on existing policy.",
        )
        assert got == expected, f"RemovePermission with label {variant!r} answered {got!r}"

    kept = _sids(sqs, url)
    assert kept == {_LABEL: "SQS:SendMessage"}, (
        f"refused removals changed the policy statements to {kept!r}"
    )

    sqs.remove_permission(QueueUrl=url, Label=_LABEL)
    _policy_becomes(sqs, url, {}, ctx)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
