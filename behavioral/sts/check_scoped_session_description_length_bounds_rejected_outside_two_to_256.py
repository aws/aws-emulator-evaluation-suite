"""scoped-session-description-length-bounds-rejected-outside-two-to-256."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-session-description-length-bounds-rejected-outside-two-to-256"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_SCOPE = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"}],
})


def _rejection(call) -> tuple[str, str]:
    """The error code and message ``call`` raises; raises itself if the call is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"accepted instead of refused, ScopedPoliciesCount {answer.get('ScopedPoliciesCount')!r}")


def _until_granted(ctx, call, attempts: int = 8):
    """``call``, re-sent while IAM still reports AccessDenied for a role or grant made moments ago."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            left = 300.0 if left is None else left
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == attempts - 1 or left < delay + 45:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials refuses a ScopedSessionDescription of 1 or 257 characters with a
    ValidationError naming the bound, and issues credentials for 2 and for 256 characters.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-scope-len-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]

    def _drop(role=name):
        try:
            iam.delete_role(RoleName=role)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)

    allowed = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["sts:GetScopedCredentials", "sts:GetCallerIdentity"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="length-probe", PolicyDocument=json.dumps(allowed))

    def _drop_policy(role=name):
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="length-probe")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_policy)

    session_name = ctx.unique_name("sim2real-len-")
    started = _until_granted(ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name))
    creds = started["Credentials"]
    # The SDK checks the minimum length itself; turn that off so the service sees the value.
    session = ctx.client("sts", config=Config(parameter_validation=False), creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    shortest = _until_granted(ctx, lambda: session.get_scoped_credentials(Policy=_SCOPE, ScopedSessionDescription="ok"))
    assert shortest["ScopedPoliciesCount"] == 1, f"2-character ScopedPoliciesCount {shortest['ScopedPoliciesCount']!r}"
    longest = session.get_scoped_credentials(Policy=_SCOPE, ScopedSessionDescription="d" * 256)
    assert longest["ScopedPoliciesCount"] == 1, f"256-character ScopedPoliciesCount {longest['ScopedPoliciesCount']!r}"
    assert longest["SessionInfo"]["Arn"] == started["AssumedRoleUser"]["Arn"], "SessionInfo.Arn changed"

    got = _rejection(lambda: session.get_scoped_credentials(Policy=_SCOPE, ScopedSessionDescription="o"))
    want = (
        "ValidationError",
        "1 validation error detected: Value 'o' at 'scopedSessionDescription' failed to satisfy "
        "constraint: Member must have length greater than or equal to 2",
    )
    assert got == want, f"a 1-character description gave {got!r}, expected {want!r}"

    too_long = "d" * 257
    got = _rejection(lambda: session.get_scoped_credentials(Policy=_SCOPE, ScopedSessionDescription=too_long))
    want = (
        "ValidationError",
        f"1 validation error detected: Value '{too_long}' at 'scopedSessionDescription' failed to "
        "satisfy constraint: Member must have length less than or equal to 256",
    )
    assert got == want, f"a 257-character description gave {got!r}, expected {want!r}"

    # The refusals left the session able to issue again at the upper bound.
    after = session.get_scoped_credentials(Policy=_SCOPE, ScopedSessionDescription="d" * 256)
    issued = {shortest["Credentials"]["AccessKeyId"], longest["Credentials"]["AccessKeyId"], after["Credentials"]["AccessKeyId"]}
    assert len(issued) == 3, f"three issues returned {len(issued)} distinct access keys"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
