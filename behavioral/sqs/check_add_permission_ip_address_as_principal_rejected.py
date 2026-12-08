"""add-permission-ip-address-as-principal-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-ip-address-as-principal-rejected"
GROUP = "permissions"
SERVICES = ["sqs"]

_ADDRESS = "198.51.100.7"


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


def _sids(sqs, url: str) -> set:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])["Attributes"]
    return {s["Sid"] for s in json.loads(attrs["Policy"])["Statement"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission grants only to account principals: an IP address in AWSAccountIds is refused
    and adds no statement, while the same grant to the queue owner's account succeeds.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_AddPermission.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-perm-addr-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))

    sqs.add_permission(QueueUrl=url, Label="OwnAccountSend", AWSAccountIds=[ctx.account],
                       Actions=["SendMessage"])
    assert _sids(sqs, url) == {"OwnAccountSend"}, (
        f"the control grant left statements {sorted(_sids(sqs, url))!r}"
    )

    got = _refusal(lambda: sqs.add_permission(
        QueueUrl=url, Label="AddressSend", AWSAccountIds=[_ADDRESS], Actions=["SendMessage"]))
    want = f"Value [{_ADDRESS}] for parameter PrincipalId is invalid. Reason: Unable to verify."
    assert got == ("InvalidParameterValue", want), (
        f"AddPermission naming an IP address answered {got!r}"
    )
    assert _sids(sqs, url) == {"OwnAccountSend"}, (
        f"the refused grant changed the policy statements to {sorted(_sids(sqs, url))!r}"
    )

    sqs.add_permission(QueueUrl=url, Label="AddressSend", AWSAccountIds=[ctx.account],
                       Actions=["SendMessage"])
    assert _sids(sqs, url) == {"OwnAccountSend", "AddressSend"}, (
        f"the same label granted to the owner account left statements {sorted(_sids(sqs, url))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
