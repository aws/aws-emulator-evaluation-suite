"""queue-policy-source-ip-condition-deny-rejects-send-outside-the-range."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-policy-source-ip-condition-deny-rejects-send-outside-the-range"
GROUP = "access-policy"
SERVICES = ["sqs"]

# A documentation range no caller of the public endpoint sends from.
_RANGE = "198.51.100.0/24"
_ATTEMPTS = 10


def _drop_queue(sqs, url: str):
    def undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    return undo


def _queue(ctx, sqs, prefix: str) -> tuple:
    url = sqs.create_queue(
        QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _ip_deny(caller_arn: str, queue_arn: str, operator: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "SendOnlyFromRange",
            "Effect": "Deny",
            "Principal": {"AWS": caller_arn},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {operator: {"aws:SourceIp": _RANGE}},
        }],
    })


def _policy(sqs, url: str) -> dict:
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])["Attributes"]
    assert "Policy" in attrs, f"the queue reports no Policy attribute: {attrs!r}"
    return json.loads(attrs["Policy"])


def _send_until(sqs, url: str, tag: str, want_denied: bool) -> tuple:
    """Send fresh bodies until the policy in force is the one wanted: ``(body, error, accepted)``."""
    accepted = []
    for attempt in range(_ATTEMPTS):
        body = f"{tag}-{attempt}"
        try:
            sqs.send_message(QueueUrl=url, MessageBody=body)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            if want_denied:
                return body, exc, accepted
        else:
            accepted.append(body)
            if not want_denied:
                return body, None, accepted
        # A policy change takes a short while to apply; back off before the next attempt.
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(
        f"after {_ATTEMPTS} sends the queue still {'accepted' if want_denied else 'denied'} "
        f"SendMessage; accepted bodies {accepted!r}"
    )


def _drain(sqs, url: str) -> list:
    bodies = []
    for _ in range(5):
        msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
            "Messages", []
        )
        for m in msgs:
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """AddPermission grants with no condition; an aws:SourceIp limit is a policy set through
    SetQueueAttributes, and a NotIpAddress deny refuses a send from outside the range.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-creating-custom-policies-access-policy-examples.html
    """
    sqs = ctx.client("sqs")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    outside_url, outside_arn = _queue(ctx, sqs, "sim2real-ipdeny-")
    inside_url, inside_arn = _queue(ctx, sqs, "sim2real-ipctl-")
    run_id = uuid.uuid4().hex[:10]

    # AddPermission takes accounts and actions only, so the statement it writes has no condition.
    label = f"grant{run_id}"
    sqs.add_permission(
        QueueUrl=outside_url, Label=label, AWSAccountIds=[ctx.account], Actions=["SendMessage"]
    )
    granted = _policy(sqs, outside_url)["Statement"]
    assert [s.get("Sid") for s in granted] == [label], (
        f"AddPermission left statements {[s.get('Sid') for s in granted]!r}, expected [{label!r}]"
    )
    assert granted[0]["Effect"] == "Allow" and "Condition" not in granted[0], (
        f"AddPermission wrote statement {granted[0]!r}, expected an unconditional Allow"
    )

    sqs.set_queue_attributes(
        QueueUrl=outside_url,
        Attributes={"Policy": _ip_deny(caller_arn, outside_arn, "NotIpAddress")},
    )
    sqs.set_queue_attributes(
        QueueUrl=inside_url,
        Attributes={"Policy": _ip_deny(caller_arn, inside_arn, "IpAddress")},
    )
    stored = _policy(sqs, outside_url)["Statement"]
    assert len(stored) == 1 and stored[0]["Condition"] == {
        "NotIpAddress": {"aws:SourceIp": _RANGE}
    }, f"the uploaded policy reads back as {stored!r}"

    denied_body, err, early = _send_until(sqs, outside_url, f"{run_id}-out", want_denied=True)
    got = (err.response["Error"]["Code"], err.response["Error"]["Message"])
    want = (
        "AccessDenied",
        f"User: {caller_arn} is not authorized to perform: sqs:sendmessage on resource: "
        f"{outside_arn} with an explicit deny in a resource-based policy",
    )
    assert got == want, f"a send from outside {_RANGE} was refused with {got!r}, expected {want!r}"

    # The legal neighbour: the same deny keyed on IpAddress spares a caller outside the range.
    control_body = f"{run_id}-in"
    sqs.send_message(QueueUrl=inside_url, MessageBody=control_body)
    assert control_body in _drain(sqs, inside_url), (
        f"the IpAddress-scoped deny queue did not deliver the control body {control_body!r}"
    )

    arrived = _drain(sqs, outside_url)
    assert denied_body not in arrived, (
        f"the refused body {denied_body!r} was delivered anyway; queue held {arrived!r}"
    )
    assert set(arrived) <= set(early), (
        f"the denying queue held bodies never accepted: {sorted(set(arrived) - set(early))!r}"
    )

    sqs.set_queue_attributes(QueueUrl=outside_url, Attributes={"Policy": ""})
    restored_body, _, _ = _send_until(sqs, outside_url, f"{run_id}-back", want_denied=False)
    assert restored_body in _drain(sqs, outside_url), (
        f"after the policy was cleared the send of {restored_body!r} was not delivered"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
