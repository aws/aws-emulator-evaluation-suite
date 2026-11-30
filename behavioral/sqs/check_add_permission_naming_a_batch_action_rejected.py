"""add-permission-naming-a-batch-action-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-naming-a-batch-action-rejected"
GROUP = "access-policy"
SERVICES = ["sqs"]

_BATCH_ACTIONS = ("SendMessageBatch", "DeleteMessageBatch", "ChangeMessageVisibilityBatch")
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"AddPermission was expected to be refused but returned {answer!r}")


def _statements(sqs, url) -> dict:
    """The queue policy's statements keyed by Sid; an absent policy reads as no statements."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get("Attributes", {})
    if "Policy" not in attrs:
        return {}
    return {s["Sid"]: s for s in json.loads(attrs["Policy"])["Statement"]}


def _drop_queue(sqs, url):
    def undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise

    return undo


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission refuses a batch action name, since the singular action grants its batch form;
    each refused grant leaves the queue policy holding only the accepted SendMessage statement.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-addperm-batch-"),
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))

    sqs.add_permission(
        QueueUrl=url, Label="singular-send", AWSAccountIds=[ctx.account], Actions=["SendMessage"]
    )
    granted = _statements(sqs, url)
    assert set(granted) == {"singular-send"}, (
        f"after one accepted grant the policy Sids were {sorted(granted)!r}, expected ['singular-send']"
    )
    assert granted["singular-send"]["Action"] == "SQS:SendMessage", (
        f"the accepted grant stored Action {granted['singular-send']['Action']!r}, "
        "expected 'SQS:SendMessage'"
    )

    for action in _BATCH_ACTIONS:
        label = f"batch-{action.lower()}"
        code, message = _refusal(
            lambda a=action, lb=label: sqs.add_permission(
                QueueUrl=url, Label=lb, AWSAccountIds=[ctx.account], Actions=[a]
            )
        )
        expected = (
            "InvalidParameterValue",
            f"Value SQS:{action} for parameter ActionName is invalid. "
            "Reason: Please refer to the appropriate WSDL for a list of valid actions.",
        )
        assert (code, message) == expected, f"AddPermission naming {action} answered {(code, message)!r}"

    after = _statements(sqs, url)
    assert set(after) == {"singular-send"}, (
        f"refused batch grants changed the policy Sids to {sorted(after)!r}"
    )
    assert after["singular-send"]["Action"] == "SQS:SendMessage", (
        f"the surviving statement's Action became {after['singular-send']['Action']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
