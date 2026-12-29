"""assume-role-session-policy-arn-naming-a-missing-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-session-policy-arn-naming-a-missing-policy-rejected"
GROUP = "session-policies"
SERVICES = ["sts"]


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused; it returned {sorted(result)!r}")


def _assume_when_visible(sts, **kwargs):
    """AssumeRole, waiting out the refusals a just-created role or policy answers until visible."""
    delay = 1.0
    for attempt in range(10):
        try:
            return sts.assume_role(**kwargs)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDenied", "ValidationError") or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A managed session policy must exist in the role's account: AssumeRole naming a policy ARN
    that was never created is refused, while the same call naming an existing policy succeeds.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role_name = ctx.unique_name("sim2real-polarn-")
    policy_name = ctx.unique_name("sim2real-polarn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    role_arn = role["Arn"]

    scope = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn}],
    }
    policy = iam.create_policy(
        PolicyName=policy_name,
        PolicyDocument=json.dumps(scope),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]
    ctx.on_cleanup(
        _teardown(lambda a=policy["Arn"]: iam.delete_policy(PolicyArn=a), "NoSuchEntity")
    )
    existing_arn = policy["Arn"]
    missing_arn = existing_arn.rsplit("/", 1)[0] + "/" + ctx.unique_name("sim2real-absent-")

    accepted = _assume_when_visible(
        sts,
        RoleArn=role_arn,
        RoleSessionName="sim2real-polarn-ok",
        PolicyArns=[{"arn": existing_arn}],
    )
    assert accepted["AssumedRoleUser"]["Arn"].endswith(
        f":assumed-role/{role_name}/sim2real-polarn-ok"
    ), f"the control session's ARN {accepted['AssumedRoleUser']['Arn']!r} names another session"

    got = _refusal(
        lambda: sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="sim2real-polarn-bad",
            PolicyArns=[{"arn": missing_arn}],
        )
    )
    expected = (
        "ValidationError",
        "At least one Policy ARN in the PolicyArns parameter does not match an existing IAM "
        "Managed Policy ARN.",
    )
    assert got == expected, (
        f"a session policy ARN naming no policy gave {got!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
