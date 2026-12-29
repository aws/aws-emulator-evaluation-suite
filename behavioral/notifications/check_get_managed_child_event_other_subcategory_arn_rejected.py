"""get-managed-child-event-other-subcategory-arn-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-managed-child-event-other-subcategory-arn-rejected"
GROUP = "authorization"
SERVICES = ["notifications", "iam", "sts"]

_ACTION = "notifications:GetManagedNotificationChildEvent"
# A new session token or inline grant is refused with these until it reaches the service.
_NOT_YET = ("AccessDeniedException", "UnrecognizedClientException")


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The error code and message ``fn`` is refused with; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {answer!r}")


def _child_arn(partition: str, account: str, category: str, sub: str) -> str:
    return (
        f"arn:{partition}:notifications::{account}:managed-notification-configuration/"
        f"category/{category}/sub-category/{sub}/event/{uuid.uuid4().hex[:27]}"
        f"/child-event/{uuid.uuid4().hex[:27]}"
    )


def _assume(ctx, role_arn: str) -> tuple[dict, str]:
    """Session credentials for ``role_arn``; a new role's trust can refuse AssumeRole briefly."""
    sts = ctx.client("sts")
    pause = 1.0
    for attempt in range(10):
        try:
            resp = sts.assume_role(RoleArn=role_arn, RoleSessionName="authz-childevt")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    k = resp["Credentials"]
    return (
        {
            "aws_access_key_id": k["AccessKeyId"],
            "aws_secret_access_key": k["SecretAccessKey"],
            "aws_session_token": k["SessionToken"],
        },
        resp["AssumedRoleUser"]["Arn"],
    )


def _once_policy_applies(ctx, fn) -> tuple[str, str]:
    """``fn``'s refusal after the inline policy takes effect; AccessDenied is retried, bounded."""
    left = ctx.time_left()
    budget = max(5.0, min(120.0, (120.0 if left is None else left) - 30.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    for _ in range(10):
        got = _refused(fn)
        if got[0] not in _NOT_YET or time.monotonic() > deadline:
            return got
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return got


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetManagedNotificationChildEvent is authorized on the child-event ARN: a grant on one
    category and sub-category reaches the lookup there and is AccessDeniedException in another.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_notifications.html
    """
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    category = "Sim2realCategory"
    granted_sub = "GrantedSub"
    other_sub = "OtherSub"
    granted_arn = _child_arn(partition, ctx.account, category, granted_sub)
    other_arn = _child_arn(partition, ctx.account, category, other_sub)

    role = ctx.unique_name("sim2real-childevt-")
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
        f"CreateRole answered an ARN of unexpected form: {role_arn!r}"
    )
    scope = (
        f"arn:{partition}:notifications::{ctx.account}:managed-notification-configuration/"
        f"category/{category}/sub-category/{granted_sub}/event/*"
    )
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": scope}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="child-event-read", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="child-event-read"), "NoSuchEntity"
    ))

    creds, session_arn = _assume(ctx, role_arn)
    # User Notifications serves its control plane from us-east-1 only.
    reader = ctx.client("notifications", region="us-east-1", creds=creds)

    inside = _once_policy_applies(ctx, lambda: reader.get_managed_notification_child_event(arn=granted_arn))
    assert inside == ("ResourceNotFoundException", f"{granted_arn} does not exist"), (
        f"a child-event ARN under the granted sub-category must reach the lookup; got {inside!r}"
    )

    code, msg = _refused(lambda: reader.get_managed_notification_child_event(arn=other_arn))
    assert code == "AccessDeniedException", (
        f"a child-event ARN in another sub-category gave {code!r}, expected AccessDeniedException"
    )
    want = (
        f"User: {session_arn} is not authorized to perform: {_ACTION} on resource: {other_arn} "
        f"because no identity-based policy allows the {_ACTION} action"
    )
    assert msg == want, f"expected denial message {want!r}, got {msg!r}"

    # Unrestricted credentials reach the lookup for the refused ARN: the denial is the role's scope.
    admin = ctx.client("notifications", region="us-east-1")
    plain = _refused(lambda: admin.get_managed_notification_child_event(arn=other_arn))
    assert plain == ("ResourceNotFoundException", f"{other_arn} does not exist"), (
        f"an unrestricted caller reading the refused ARN got {plain!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
