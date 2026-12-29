"""explicit-deny-on-one-configuration-overrides-wildcard-allow."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explicit-deny-on-one-configuration-overrides-wildcard-allow"
GROUP = "authorization"
SERVICES = ["notifications", "iam", "sts"]

_ACTION = "notifications:GetNotificationConfiguration"
# A new session token or inline grant is refused with these until it reaches the service.
_NOT_YET = ("AccessDeniedException", "UnrecognizedClientException")


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: a failed ``undo()`` raises unless its code is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``fn``'s error code and message; if ``fn`` succeeds this raises with what it returned."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {out!r}")


def _role_session(ctx, role_arn: str) -> tuple[dict, str]:
    """Assume ``role_arn``, retrying AccessDenied a bounded number of times while trust propagates."""
    sts = ctx.client("sts")
    wait = 1.0
    for attempt in range(10):
        try:
            r = sts.assume_role(RoleArn=role_arn, RoleSessionName="authz-denywins")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 8.0)
    c = r["Credentials"]
    return (
        {
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        },
        r["AssumedRoleUser"]["Arn"],
    )


def _after_propagation(ctx, fn) -> tuple[str, str]:
    """``fn``'s refusal once the new inline policy is effective; AccessDenied retried, bounded."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(5.0, min(120.0, (120.0 if left is None else left) - 30.0))
    wait = 1.0
    for _ in range(10):
        got = _error(fn)
        if got[0] not in _NOT_YET or time.monotonic() > deadline:
            return got
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    return got


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny on one configuration ARN wins over an Allow on configuration/*: that ARN is
    AccessDeniedException naming the explicit deny while a sibling ARN reaches the lookup.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    prefix = f"arn:{partition}:notifications::{ctx.account}:configuration/"
    denied_arn = prefix + uuid.uuid4().hex[:27]
    open_arn = prefix + uuid.uuid4().hex[:27]

    role = ctx.unique_name("sim2real-denywins-")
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
        f"CreateRole returned {role_arn!r}, not a role ARN in this account"
    )
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": _ACTION, "Resource": prefix + "*"},
            {"Effect": "Deny", "Action": _ACTION, "Resource": denied_arn},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="allow-all-but-one", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="allow-all-but-one"), "NoSuchEntity"
    ))

    creds, session_arn = _role_session(ctx, role_arn)
    # User Notifications serves its control plane from us-east-1 only.
    caller = ctx.client("notifications", region="us-east-1", creds=creds)

    allowed = _after_propagation(ctx, lambda: caller.get_notification_configuration(arn=open_arn))
    assert allowed == (
        "ResourceNotFoundException", f"notification configuration with arn {open_arn} not found"
    ), f"a configuration ARN under the wildcard Allow must reach the lookup; got {allowed!r}"

    code, msg = _error(lambda: caller.get_notification_configuration(arn=denied_arn))
    assert code == "AccessDeniedException", (
        f"the explicitly denied configuration ARN gave {code!r}, expected AccessDeniedException"
    )
    want = (
        f"User: {session_arn} is not authorized to perform: {_ACTION} on resource: {denied_arn} "
        f"with an explicit deny in an identity-based policy"
    )
    assert msg == want, f"expected denial message {want!r}, got {msg!r}"

    # Without the role's policy the same ARN reaches the lookup, so the refusal is the Deny alone.
    admin = ctx.client("notifications", region="us-east-1")
    plain = _error(lambda: admin.get_notification_configuration(arn=denied_arn))
    assert plain == (
        "ResourceNotFoundException", f"notification configuration with arn {denied_arn} not found"
    ), f"an unrestricted caller reading the denied ARN got {plain!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
