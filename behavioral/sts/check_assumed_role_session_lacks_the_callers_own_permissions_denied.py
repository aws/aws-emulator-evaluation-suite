"""assumed-role-session-lacks-the-callers-own-permissions-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assumed-role-session-lacks-the-callers-own-permissions-denied"
GROUP = "role-permission-boundary"
SERVICES = ["sts"]

# A denial may end with a pointer to the request's authorization details; its region and id are
# per request, so only that trailing pointer is read back from the answer.
_DETAILS_POINTER = re.compile(
    r"\. Go to https://[a-z0-9-]+\.console\.aws\.amazon\.com/iam/home\?region=[a-z0-9-]+"
    r"#/authorization-details/(?P<id>\w+) for complete details, or call the "
    r"GetRequestAuthorizationDetails API with the following authorization id: (?P=id)"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {str(answer)[:300]}")


def _with_pointer(message: str, head: str) -> str:
    """``head``, followed by the authorization-details pointer when ``message`` carries one."""
    tail = message[len(head):] if message.startswith(head) else ""
    return head + tail if _DETAILS_POINTER.fullmatch(tail) else head


def _until_allowed(fn, what: str):
    """``fn()`` once it stops answering AccessDenied, while an IAM change propagates."""
    last = None
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc.response["Error"].get("Message", "")
        time.sleep(min(1.5 * (attempt + 1), 8.0))
    raise AssertionError(f"{what} was still AccessDenied after 10 attempts: {last!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role session can do only what the role's policy grants: iam:GetRole on a role the caller
    itself may read is denied to the session until the role's own policy names that role.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/tutorial_cross-account-with-roles.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": ctx.account},
            "Action": "sts:AssumeRole",
        }],
    })
    holder = ctx.unique_name("sim2real-own-perm-")[:64]
    holder_arn = iam.create_role(
        RoleName=holder, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=holder: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(holder)}", holder_arn), (
        f"the assumed role's ARN has an unexpected form ({len(holder_arn)} chars)"
    )

    other = ctx.unique_name("sim2real-own-tgt-")[:64]
    other_arn = iam.create_role(
        RoleName=other, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=other: iam.delete_role(RoleName=n), "NoSuchEntity"))

    # The calling identity itself may read the second role.
    seen_by_caller = iam.get_role(RoleName=other)["Role"]
    assert seen_by_caller["Arn"] == other_arn, (
        f"the caller read back a different role: {seen_by_caller['RoleName']!r}"
    )

    def grant(*arns: str) -> None:
        iam.put_role_policy(RoleName=holder, PolicyName="read-roles", PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": list(arns)}],
        }))

    grant(holder_arn)
    ctx.on_cleanup(_teardown(
        lambda n=holder: iam.delete_role_policy(RoleName=n, PolicyName="read-roles"),
        "NoSuchEntity",
    ))

    session = "own-perm-probe"
    issued = _until_allowed(
        lambda: sts.assume_role(RoleArn=holder_arn, RoleSessionName=session),
        "AssumeRole on the new role",
    )
    session_arn = issued["AssumedRoleUser"]["Arn"]
    partition = holder_arn.split(":")[1]
    assert session_arn == f"arn:{partition}:sts::{ctx.account}:assumed-role/{holder}/{session}", (
        f"AssumedRoleUser.Arn names session {session_arn.split('/')[-1]!r} of an unexpected role"
    )
    keys = issued["Credentials"]
    as_role = ctx.client("iam", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })

    # Positive control: what the role grants, the session may do.
    own = _until_allowed(lambda: as_role.get_role(RoleName=holder), "GetRole on the role itself")
    assert own["Role"]["Arn"] == holder_arn, (
        f"the session read back role {own['Role']['RoleName']!r} instead of its own"
    )

    code, message = _refusal(lambda: as_role.get_role(RoleName=other))
    head = (
        f"User: {session_arn} is not authorized to perform: iam:GetRole on resource: role {other} "
        "because no identity-based policy allows the iam:GetRole action"
    )
    assert (code, message) == ("AccessDenied", _with_pointer(message, head)), (
        f"GetRole on a role only the caller may read answered {code!r}: {message!r}"
    )

    # The caller's own access is untouched by the refusal.
    again = iam.get_role(RoleName=other)["Role"]
    assert again["Arn"] == other_arn, f"the caller now reads role {again['RoleName']!r}"

    # Once the role's own policy names the second role, the same session may read it.
    grant(holder_arn, other_arn)
    granted = _until_allowed(
        lambda: as_role.get_role(RoleName=other), "GetRole on the second role after the grant"
    )
    assert granted["Role"]["Arn"] == other_arn, (
        f"after the grant the session read role {granted['Role']['RoleName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
