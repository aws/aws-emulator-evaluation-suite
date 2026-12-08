"""add-permission-account-arn-instead-of-account-id-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-account-arn-instead-of-account-id-rejected"
GROUP = "permissions"
SERVICES = ["sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _policy_text(sqs, url: str):
    """The queue's Policy attribute, or None while the queue has none."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get("Attributes", {})
    return attrs.get("Policy")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWSAccountIds takes bare account numbers: the account's root ARN in its place is refused
    and writes no policy, and the bare number of the same account is then granted.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_AddPermission.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-perm-arn-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    root_arn = f"arn:aws:iam::{ctx.account}:root"

    got = _refusal(lambda: sqs.add_permission(
        QueueUrl=url, Label="RootArnReceive", AWSAccountIds=[root_arn], Actions=["ReceiveMessage"]))
    want = f"Value [{root_arn}] for parameter PrincipalId is invalid. Reason: Unable to verify."
    assert got == ("InvalidParameterValue", want), (
        f"AddPermission naming the account by its root ARN answered {got!r}"
    )
    leftover = _policy_text(sqs, url)
    assert leftover is None, f"the refused grant left a Policy attribute: {leftover!r}"

    sqs.add_permission(QueueUrl=url, Label="RootArnReceive", AWSAccountIds=[ctx.account],
                       Actions=["ReceiveMessage"])
    text = _policy_text(sqs, url)
    assert text is not None, "the grant to the bare account number wrote no Policy attribute"
    (stmt,) = json.loads(text)["Statement"]
    assert (stmt["Sid"], stmt["Principal"]) == ("RootArnReceive", {"AWS": root_arn}), (
        f"the granted statement is Sid={stmt['Sid']!r}; its principal is the account root: "
        f"{stmt['Principal'] == {'AWS': root_arn}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
