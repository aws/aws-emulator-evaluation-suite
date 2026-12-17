"""scoped-credentials-session-description-length-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-session-description-length-rejected"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_SHORTEST = 2
_LONGEST = 256
_SCOPE = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}],
})


def _describe(n: int) -> str:
    """A description of exactly ``n`` characters from the member's allowed set, spaces included."""
    return ("nightly report job #7 " * (n // 22 + 1))[:n]


def _code_and_message(call) -> tuple[str, str]:
    """The refusal ``call`` raises; succeeding is itself a failure."""
    try:
        issued = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused but was granted: {issued!r}")


def _retry_access_denied(ctx, call, attempts: int = 8):
    """``call``, repeated with backoff while a just-attached permission still answers AccessDenied."""
    wait = 1.0
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            left = 600.0 if left is None else left
            if exc.response["Error"]["Code"] != "AccessDenied" or n == attempts - 1 or left < wait + 60:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    raise AssertionError("unreachable")


def _signed_as(ctx, creds: dict, validate: bool = True):
    """An STS client that signs with the temporary ``creds`` an STS call returned."""
    return ctx.client(
        "sts",
        config=Config(parameter_validation=validate),
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials refuses a ScopedSessionDescription of 257 or of 1 character with
    ValidationError naming the bound, and scopes the session with one of 256 or 2 characters,
    whose credentials then sign as the same session.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-behav-scdesc-")

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]

    def _remove_role(name=role):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_remove_role)

    permissions = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["sts:GetScopedCredentials", "sts:GetCallerIdentity"],
            "Resource": "*",
        }],
    })
    iam.put_role_policy(RoleName=role, PolicyName="scope-down-self", PolicyDocument=permissions)

    def _remove_permissions(name=role):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="scope-down-self")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_remove_permissions)

    session = _retry_access_denied(
        ctx,
        lambda: sts.assume_role(
            RoleArn=role_arn, RoleSessionName=ctx.unique_name("sim2real-scdesc-"), DurationSeconds=900
        ),
    )
    session_arn = session["AssumedRoleUser"]["Arn"]
    # A too-short description is caught by a validating SDK before it is sent.
    raw = _signed_as(ctx, session["Credentials"], validate=False)

    for n, side, bound in ((_LONGEST + 1, "less", _LONGEST), (_SHORTEST - 1, "greater", _SHORTEST)):
        text = _describe(n)
        got = _code_and_message(
            lambda t=text: raw.get_scoped_credentials(Policy=_SCOPE, ScopedSessionDescription=t)
        )
        want = (
            "ValidationError",
            f"1 validation error detected: Value '{text}' at 'scopedSessionDescription' failed to "
            f"satisfy constraint: Member must have length {side} than or equal to {bound}",
        )
        assert got == want, f"{n}-character description: expected {want!r}, got {got!r}"

    for n in (_LONGEST, _SHORTEST):
        scoped = _retry_access_denied(
            ctx, lambda k=n: raw.get_scoped_credentials(Policy=_SCOPE, ScopedSessionDescription=_describe(k))
        )
        assert scoped["ScopedPoliciesCount"] == 1, (
            f"{n}-character description: ScopedPoliciesCount {scoped['ScopedPoliciesCount']!r}"
        )
        assert scoped["SessionInfo"]["Arn"] == session_arn, (
            f"{n}-character description: scoped ARN {scoped['SessionInfo']['Arn']!r}, session {session_arn!r}"
        )
        who = _retry_access_denied(ctx, lambda c=scoped["Credentials"]: _signed_as(ctx, c).get_caller_identity())
        assert who["Arn"] == session_arn, (
            f"{n}-character description: scoped credentials sign as {who['Arn']!r}, expected {session_arn!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
