"""get-configuration-outside-role-policy-resource-denied."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-configuration-outside-role-policy-resource-denied"
GROUP = "permission-chain"
SERVICES = ["iam", "notifications"]

_ACTION = "notifications:GetNotificationConfiguration"
# Refusals a new session draws until its credentials and inline policy reach the service.
_NOT_YET = ("AccessDeniedException", "UnrecognizedClientException")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the refusal ``call`` raises; an unexpected success raises too."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _config_id():
    """A configuration id in the documented [a-z0-9]{27} form that no account holds."""
    return uuid.uuid4().hex[:27]


def _assume(sts, role_arn, session, budget_s):
    """Credentials for the new role, retried while its trust policy is still propagating."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for _ in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            return {
                "aws_access_key_id": got["AccessKeyId"],
                "aws_secret_access_key": got["SecretAccessKey"],
                "aws_session_token": got["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"the new role could not be assumed within {budget_s:.0f}s")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed GetNotificationConfiguration on one configuration ARN reaches the service
    for that ARN and is refused with AccessDeniedException for any other configuration ARN.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_notifications.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    allowed_id, other_id = _config_id(), _config_id()
    allowed_arn = f"arn:{partition}:notifications::{ctx.account}:configuration/{allowed_id}"
    other_arn = f"arn:{partition}:notifications::{ctx.account}:configuration/{other_id}"

    role = ctx.unique_name("sim2real-xsvc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "iam-notifications"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": allowed_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-one-configuration",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="read-one-configuration"),
        "NoSuchEntity"))

    session = "sim2real-reader"
    creds = _assume(sts, role_arn, session, min(120.0, left / 4))
    # User Notifications serves its control plane from us-east-1 for every Region it covers.
    notif = ctx.client("notifications", region="us-east-1", creds=creds)

    # The inline policy reaches the new session after a propagation delay: the allowed ARN is
    # refused until it does, then answers from the service itself.
    deadline = time.monotonic() + min(120.0, left / 4)
    pause = 1.0
    for _ in range(10):
        allowed = _refusal(lambda: notif.get_notification_configuration(arn=allowed_arn))
        if allowed[0] not in _NOT_YET or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    unknown = (
        "ResourceNotFoundException",
        f"notification configuration with arn {allowed_arn} not found",
    )
    assert allowed == unknown, (
        f"the allowed configuration ARN should pass IAM and be unknown to the service: "
        f"expected {unknown!r}, got {allowed!r}"
    )

    denied = _refusal(lambda: notif.get_notification_configuration(arn=other_arn))
    principal = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session}"
    expected = (
        "AccessDeniedException",
        f"User: {principal} is not authorized to perform: {_ACTION} on resource: {other_arn} "
        f"because no identity-based policy allows the {_ACTION} action",
    )
    assert denied == expected, f"configuration outside the policy: expected {expected!r}, got {denied!r}"

    again = _refusal(lambda: notif.get_notification_configuration(arn=allowed_arn))
    assert again == unknown, (
        f"after the denial the allowed ARN should still pass IAM: expected {unknown!r}, got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
