"""delete-notification-configuration-outside-granted-arn-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-notification-configuration-outside-granted-arn-rejected"
GROUP = "authorization"
SERVICES = ["notifications", "iam", "sts"]

_ACTION = "notifications:DeleteNotificationConfiguration"
# A new session token or inline grant is refused with these until it reaches the service.
_NOT_YET = ("AccessDeniedException", "UnrecognizedClientException")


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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return max(5.0, min(cap_s, (cap_s if left is None else left) - 30.0))


def _session(ctx, role_arn: str) -> tuple[dict, str]:
    """Credentials for a session of ``role_arn``, retrying while the new role's trust propagates."""
    sts = ctx.client("sts")
    delay = 1.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="authz-cfgdel")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    c = got["Credentials"]
    creds = {
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    }
    return creds, got["AssumedRoleUser"]["Arn"]


def _past_authorization(ctx, fn) -> tuple[str, str]:
    """The refusal of ``fn`` once the role's inline policy is in force (AccessDenied until then)."""
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    delay = 1.0
    for _ in range(10):
        code, msg = _refusal(fn)
        if code not in _NOT_YET or time.monotonic() > deadline:
            return code, msg
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    return code, msg


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy granting DeleteNotificationConfiguration on one configuration ARN lets that ARN
    through to the resource lookup and refuses a sibling configuration ARN with AccessDeniedException.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_notifications.html
    """
    iam = ctx.client("iam")
    # User Notifications serves its control plane from us-east-1 only.
    admin = ctx.client("notifications", region="us-east-1")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    granted_id = uuid.uuid4().hex[:27]
    other_id = uuid.uuid4().hex[:27]
    granted_arn = f"arn:{partition}:notifications::{ctx.account}:configuration/{granted_id}"
    other_arn = f"arn:{partition}:notifications::{ctx.account}:configuration/{other_id}"

    role = ctx.unique_name("sim2real-cfgdel-")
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
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected form: {role_arn!r}"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": granted_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="scoped-delete", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="scoped-delete"), "NoSuchEntity"
    ))

    creds, session_arn = _session(ctx, role_arn)
    as_role = ctx.client("notifications", region="us-east-1", creds=creds)

    granted = _past_authorization(ctx, lambda: as_role.delete_notification_configuration(arn=granted_arn))
    assert granted == (
        "ResourceNotFoundException", f"notification configuration with arn {granted_arn} not found"
    ), f"the granted ARN must pass authorization and reach the lookup; got {granted!r}"

    code, msg = _refusal(lambda: as_role.delete_notification_configuration(arn=other_arn))
    assert code == "AccessDeniedException", (
        f"deleting a configuration ARN the policy does not name gave {code!r}, expected AccessDeniedException"
    )
    expected = (
        f"User: {session_arn} is not authorized to perform: {_ACTION} on resource: {other_arn} "
        f"because no identity-based policy allows the {_ACTION} action"
    )
    assert msg == expected, f"expected denial message {expected!r}, got {msg!r}"

    # The caller's own unrestricted credentials reach the lookup for the same ARN, so the denial
    # came from the role's scope and not from the ARN.
    unscoped = _refusal(lambda: admin.delete_notification_configuration(arn=other_arn))
    assert unscoped == (
        "ResourceNotFoundException", f"notification configuration with arn {other_arn} not found"
    ), f"an unrestricted caller deleting the refused ARN got {unscoped!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
