"""add-permission-naming-the-own-account-leaves-a-policyless-role-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-naming-the-own-account-leaves-a-policyless-role-denied"
GROUP = "overly-permissive"
SERVICES = ["sqs"]

_SESSION = "sqs-account-grant"
_RETRIES = 10


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> dict:
    """The error ``fn`` raises; a call that succeeds fails the check, naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _once_propagated(fn, code: str = "AccessDenied"):
    """``fn()`` once IAM or queue-policy propagation stops it answering ``code``; bounded, backing off."""
    delay = 1.0
    attempt = 0
    while True:
        attempt += 1
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt >= _RETRIES:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _session_creds(ctx, role_arn: str) -> dict:
    sts = ctx.client("sts")
    c = _once_propagated(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION))["Credentials"]
    return {
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    }


def _new_queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _visible_bodies(sqs, url: str) -> list[str]:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", [])
    return [m["Body"] for m in msgs]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AddPermission naming the queue's own account delegates to IAM: a role with no identity policy
    stays AccessDenied on SendMessage and nothing lands, while a statement naming the role admits it;
    once the role's own policy allows SendMessage, the account grant lets the same session send.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    account = ctx.account

    role_name = ctx.unique_name("sim2real-acctgrant-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    delegated_url, delegated_arn = _new_queue(ctx, sqs, "sim2real-acctgrant-acct-")
    named_url, named_arn = _new_queue(ctx, sqs, "sim2real-acctgrant-role-")

    sqs.add_permission(
        QueueUrl=delegated_url, Label="own-account-send", AWSAccountIds=[account], Actions=["SendMessage"]
    )
    stored = json.loads(
        sqs.get_queue_attributes(QueueUrl=delegated_url, AttributeNames=["Policy"])["Attributes"]["Policy"]
    )
    principals = [s["Principal"] for s in stored["Statement"]]
    assert principals == [{"AWS": f"arn:aws:iam::{account}:root"}], (
        f"AddPermission stored principals {principals!r}, expected the account root principal only"
    )

    role_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "role-send",
            "Effect": "Allow",
            "Principal": {"AWS": role_arn},
            "Action": "sqs:SendMessage",
            "Resource": named_arn,
        }],
    })
    # A queue policy naming a role is refused until the new role is visible to SQS.
    _once_propagated(
        lambda: sqs.set_queue_attributes(QueueUrl=named_url, Attributes={"Policy": role_policy}),
        "InvalidAttributeValue",
    )

    role_sqs = ctx.client("sqs", creds=_session_creds(ctx, role_arn))

    # Positive control: a statement naming the role itself needs no identity policy in the same account.
    _once_propagated(lambda: role_sqs.send_message(QueueUrl=named_url, MessageBody="via-role-statement"))
    named_bodies = _visible_bodies(sqs, named_url)
    assert named_bodies == ["via-role-statement"], (
        f"the role-statement queue held {named_bodies!r}, expected ['via-role-statement']"
    )

    err = _refusal(lambda: role_sqs.send_message(QueueUrl=delegated_url, MessageBody="via-account-grant"))
    assert err["Code"] == "AccessDenied", f"a policyless role sending under an account grant got code {err['Code']!r}"
    msg = err["Message"]
    assert (
        msg.startswith("User: ")
        and " is not authorized to perform: sqs:sendmessage on resource: " in msg
        and msg.endswith(" because no identity-based policy allows the sqs:sendmessage action")
    ), "the account-grant refusal did not name the sendmessage action and the missing identity-based policy"
    leaked = _visible_bodies(sqs, delegated_url)
    assert leaked == [], f"the refused send still left {leaked!r} on the account-grant queue"

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="send-to-delegated-queue",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": delegated_arn}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="send-to-delegated-queue"), "NoSuchEntity"
    ))

    _once_propagated(lambda: role_sqs.send_message(QueueUrl=delegated_url, MessageBody="via-account-grant"))
    delivered = _visible_bodies(sqs, delegated_url)
    assert delivered == ["via-account-grant"], (
        f"after the identity policy allowed it, the account-grant queue held {delivered!r}, "
        "expected ['via-account-grant']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
