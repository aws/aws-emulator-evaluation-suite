"""list-managed-channel-associations-other-configuration-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-managed-channel-associations-other-configuration-rejected"
GROUP = "authorization"
SERVICES = ["notifications", "iam", "sts"]

_ACTION = "notifications:ListManagedNotificationChannelAssociations"
# A new session token or inline grant is refused with these until it reaches the service.
_NOT_YET = ("AccessDeniedException", "UnrecognizedClientException")


def _teardown(undo, *not_found: str):
    """Wrap ``undo()`` for ctx.on_cleanup so that only ``not_found`` codes are tolerated."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """What ``fn`` is refused with, as (code, message); it raises if ``fn`` succeeds."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a refusal was expected, the call answered {reply!r}")


def _sign_in(ctx, role_arn: str) -> tuple[dict, str]:
    """Assume ``role_arn``; AccessDenied while its trust policy propagates is retried, bounded."""
    sts = ctx.client("sts")
    step = 1.0
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName="authz-mgdchan")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(step)
        step = min(step * 2, 8.0)
    k = out["Credentials"]
    return (
        {
            "aws_access_key_id": k["AccessKeyId"],
            "aws_secret_access_key": k["SecretAccessKey"],
            "aws_session_token": k["SessionToken"],
        },
        out["AssumedRoleUser"]["Arn"],
    )


def _effective(ctx, fn) -> tuple[str, str]:
    """``fn``'s refusal after the inline grant applies; AccessDenied is retried within a bound."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(5.0, min(120.0, (120.0 if left is None else left) - 30.0))
    step = 1.0
    for _ in range(10):
        got = _rejection(fn)
        if got[0] not in _NOT_YET or time.monotonic() > deadline:
            return got
        time.sleep(step)
        step = min(step * 2, 16.0)
    return got


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListManagedNotificationChannelAssociations is authorized on the managed configuration ARN:
    a grant on one category and sub-category reaches the lookup, another is AccessDeniedException.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_notifications.html
    """
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    base = f"arn:{partition}:notifications::{ctx.account}:managed-notification-configuration/category/"
    granted_arn = base + "Sim2realGranted/sub-category/Sim2realSub"
    other_arn = base + "Sim2realOther/sub-category/Sim2realSub"

    role = ctx.unique_name("sim2real-mgdchan-")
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
        f"CreateRole returned an ARN outside the expected form: {role_arn!r}"
    )
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": granted_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="one-managed-config", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="one-managed-config"), "NoSuchEntity"
    ))

    creds, session_arn = _sign_in(ctx, role_arn)
    # User Notifications serves its control plane from us-east-1 only.
    member = ctx.client("notifications", region="us-east-1", creds=creds)

    inside = _effective(ctx, lambda: member.list_managed_notification_channel_associations(
        managedNotificationConfigurationArn=granted_arn))
    assert inside == (
        "ResourceNotFoundException", f"ManagedNotificationConfigurationArn with arn {granted_arn} not found"
    ), (
        f"the granted managed configuration ARN must reach the lookup; got {inside!r}"
    )

    code, msg = _rejection(lambda: member.list_managed_notification_channel_associations(
        managedNotificationConfigurationArn=other_arn))
    assert code == "AccessDeniedException", (
        f"a managed configuration ARN the grant does not name gave {code!r}, expected AccessDeniedException"
    )
    want = (
        f"User: {session_arn} is not authorized to perform: {_ACTION} on resource: {other_arn} "
        f"because no identity-based policy allows the {_ACTION} action"
    )
    assert msg == want, f"expected denial message {want!r}, got {msg!r}"

    admin = ctx.client("notifications", region="us-east-1")
    plain = _rejection(lambda: admin.list_managed_notification_channel_associations(
        managedNotificationConfigurationArn=other_arn))
    # Unrestricted credentials reach the lookup for the refused ARN: the denial is the grant's scope.
    assert plain == (
        "ResourceNotFoundException", f"ManagedNotificationConfigurationArn with arn {other_arn} not found"
    ), f"an unrestricted caller on the refused ARN got {plain!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
