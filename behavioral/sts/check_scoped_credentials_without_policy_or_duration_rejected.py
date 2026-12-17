"""scoped-credentials-without-policy-or-duration-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-without-policy-or-duration-rejected"
GROUP = "credential-issuance"
SERVICES = ["sts"]


def _code_and_message(call) -> tuple[str, str]:
    """What the refusal of ``call`` says; a call that issues credentials fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"credentials were issued: ScopedPoliciesCount {answer.get('ScopedPoliciesCount')!r}")


def _while_propagating(ctx, call, attempts: int = 8):
    """Re-send ``call`` with backoff while a newly made role or inline grant answers AccessDenied."""
    gap = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            left = 300.0 if left is None else left
            out_of_tries = attempt == attempts - 1 or left < gap + 45
            if exc.response["Error"]["Code"] != "AccessDenied" or out_of_tries:
                raise
        time.sleep(gap)
        gap = min(gap * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials with neither Policy nor DurationSeconds, or with DurationSeconds 0, is a
    ValidationError; DurationSeconds 1 alone issues credentials that add no scope-down layer.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role_name = ctx.unique_name("sim2real-scope-req-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]

    def _gone_role(name=role_name):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_gone_role)

    inline = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["sts:GetScopedCredentials", "sts:GetCallerIdentity"],
            "Resource": "*",
        }],
    })
    iam.put_role_policy(RoleName=role_name, PolicyName="required-members", PolicyDocument=inline)

    def _gone_inline(name=role_name):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="required-members")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_gone_inline)

    session_name = ctx.unique_name("sim2real-req-")
    assumed = _while_propagating(ctx, lambda: sts.assume_role(RoleArn=arn, RoleSessionName=session_name))
    parent = assumed["Credentials"]
    # The SDK refuses DurationSeconds 0 itself; turn that off so the service answers.
    caller = ctx.client("sts", config=Config(parameter_validation=False), creds={
        "aws_access_key_id": parent["AccessKeyId"],
        "aws_secret_access_key": parent["SecretAccessKey"],
        "aws_session_token": parent["SessionToken"],
    })

    # Smallest legal duration on its own: issued, with no scope-down layer and inside the parent's life.
    brief = _while_propagating(ctx, lambda: caller.get_scoped_credentials(DurationSeconds=1))
    assert brief["ScopedPoliciesCount"] == 0, f"a duration-only issue counts {brief['ScopedPoliciesCount']!r} layers"
    assert brief["Credentials"]["Expiration"] <= parent["Expiration"], (
        f"scoped expiration {brief['Credentials']['Expiration']!r} is past the session's {parent['Expiration']!r}"
    )
    assert brief["SessionInfo"]["Arn"] == assumed["AssumedRoleUser"]["Arn"], "SessionInfo.Arn changed"

    got = _code_and_message(lambda: caller.get_scoped_credentials())
    want = ("ValidationError", "At least one of the Policy or DurationSeconds parameters must be specified.")
    assert got == want, f"a request with neither member gave {got!r}, expected {want!r}"

    got = _code_and_message(lambda: caller.get_scoped_credentials(DurationSeconds=0))
    want = (
        "ValidationError",
        "1 validation error detected: Value '0' at 'durationSeconds' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    )
    assert got == want, f"DurationSeconds 0 gave {got!r}, expected {want!r}"

    # Restored: the same session issues again once a member is supplied.
    restored = caller.get_scoped_credentials(DurationSeconds=900)
    assert restored["ScopedPoliciesCount"] == 0, f"ScopedPoliciesCount {restored['ScopedPoliciesCount']!r}"
    assert restored["Credentials"]["AccessKeyId"] != brief["Credentials"]["AccessKeyId"], "two issues shared one key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
