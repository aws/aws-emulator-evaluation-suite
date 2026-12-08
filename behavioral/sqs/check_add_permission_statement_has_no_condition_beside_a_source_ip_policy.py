"""add-permission-statement-has-no-condition-beside-a-source-ip-policy."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-statement-has-no-condition-beside-a-source-ip-policy"
GROUP = "permissions"
SERVICES = ["sqs"]

_CIDR = "198.51.100.0/24"
_IP_SID = "SendFromDocumentationRange"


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


def _statements(sqs, url: str) -> dict:
    """The queue policy's statements keyed by Sid."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])["Attributes"]
    return {s["Sid"]: s for s in json.loads(attrs["Policy"])["Statement"]}


def _source_ip(stmt: dict):
    return stmt.get("Condition", {}).get("IpAddress", {}).get("aws:SourceIp")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddPermission writes a statement with no Condition, so it cannot carry an IP restriction,
    and adds it beside a SetQueueAttributes policy whose aws:SourceIp condition stays intact.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_AddPermission.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-perm-ip-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    own_root = f"arn:aws:iam::{ctx.account}:root"

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": _IP_SID,
            "Effect": "Allow",
            "Principal": {"AWS": own_root},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"IpAddress": {"aws:SourceIp": _CIDR}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    before = _statements(sqs, url)
    assert set(before) == {_IP_SID}, f"policy statements after SetQueueAttributes: {sorted(before)!r}"
    assert _source_ip(before[_IP_SID]) == _CIDR, (
        f"the stored statement's aws:SourceIp is {_source_ip(before[_IP_SID])!r}, expected {_CIDR!r}"
    )

    label = "ReceiveByOwnAccount"
    sqs.add_permission(QueueUrl=url, Label=label, AWSAccountIds=[ctx.account],
                       Actions=["ReceiveMessage"])
    after = _statements(sqs, url)
    assert set(after) == {_IP_SID, label}, (
        f"after AddPermission the statements are {sorted(after)!r}, expected {_IP_SID!r} and {label!r}"
    )
    added = after[label]
    assert "Condition" not in added, f"the AddPermission statement carries a Condition: {added!r}"
    assert sorted(added) == ["Action", "Effect", "Principal", "Resource", "Sid"], (
        f"the AddPermission statement has keys {sorted(added)!r}"
    )
    assert (added["Effect"], added["Action"], added["Resource"]) == ("Allow", "SQS:ReceiveMessage", arn), (
        f"the AddPermission statement reads Effect={added['Effect']!r} Action={added['Action']!r}; "
        f"its Resource is the queue: {added['Resource'] == arn}"
    )
    assert added["Principal"] == {"AWS": own_root}, (
        f"the AddPermission statement's Principal is {added['Principal']!r}, expected the granting "
        "account's root ARN"
    )
    assert _source_ip(after[_IP_SID]) == _CIDR, (
        f"AddPermission changed the existing statement's aws:SourceIp to {_source_ip(after[_IP_SID])!r}"
    )

    sqs.remove_permission(QueueUrl=url, Label=label)
    final = _statements(sqs, url)
    assert set(final) == {_IP_SID}, f"after RemovePermission the statements are {sorted(final)!r}"
    assert _source_ip(final[_IP_SID]) == _CIDR, (
        f"RemovePermission changed the remaining aws:SourceIp to {_source_ip(final[_IP_SID])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
