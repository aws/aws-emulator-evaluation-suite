"""scoped-credentials-cannot-outlive-the-calling-session."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-cannot-outlive-the-calling-session"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_PARENT_S = 1200
_GRANTED_S = 1000
_OVER_S = 60
_TOLERANCE_S = 10


def _refusal(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; returning normally is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _until_allowed(ctx, call, code: str, tries: int = 8):
    """Repeat ``call`` while it fails with ``code``, the answer a not yet propagated grant gives."""
    pause = 1.0
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            left = 600.0 if left is None else left
            if exc.response["Error"]["Code"] != code or n == tries - 1 or left < pause + 60:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials refuses a DurationSeconds longer than the calling session's lifetime,
    stating the remaining seconds, and grants a shorter one above 900 s that the session outlives."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-behav-scoped-life-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _remove_role(name=role):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_remove_role)

    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="scope-own-session", PolicyDocument=json.dumps(grant))

    def _remove_grant(name=role):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="scope-own-session")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_remove_grant)

    session = _until_allowed(
        ctx,
        lambda: sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName=ctx.unique_name("sim2real-behav-life-"),
            DurationSeconds=_PARENT_S,
        ),
        "AccessDenied",
    )["Credentials"]
    caller = ctx.client(
        "sts",
        creds={
            "aws_access_key_id": session["AccessKeyId"],
            "aws_secret_access_key": session["SecretAccessKey"],
            "aws_session_token": session["SessionToken"],
        },
    )
    narrow = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}],
    })

    # The legal neighbour first: a duration inside the session's lifetime is granted.
    granted = _until_allowed(
        ctx, lambda: caller.get_scoped_credentials(Policy=narrow, DurationSeconds=_GRANTED_S), "AccessDenied"
    )
    # Both expirations are the target's own: the session was issued for _PARENT_S and the scoped
    # credentials, issued later, for _GRANTED_S, so the session outlives them by at most the difference.
    outlives = (session["Expiration"] - granted["Credentials"]["Expiration"]).total_seconds()
    assert 0 < outlives <= _PARENT_S - _GRANTED_S + _TOLERANCE_S, (
        f"the session expires {outlives:.0f} s after its {_GRANTED_S} s scoped credentials"
    )
    assert granted["ScopedPoliciesCount"] == 1, f"ScopedPoliciesCount {granted['ScopedPoliciesCount']!r}"

    # More than the session was ever issued for, and below 1800 s, so no fixed duration cap explains it.
    asked = _PARENT_S + _OVER_S
    code, message = _refusal(
        lambda: caller.get_scoped_credentials(Policy=narrow, DurationSeconds=asked)
    )
    # The refusal names the remaining seconds, which depend on when it is sent.
    words = message.split(" ")
    stated = words[-2] if len(words) >= 2 else ""
    assert stated.isdigit(), f"{code!r}: {message!r} names no remaining lifetime"
    expected = (
        "The requested DurationSeconds exceeds the remaining lifetime of the calling session. "
        f"Remaining session lifetime is {stated} seconds."
    )
    assert (code, message) == ("InsufficientSessionLifetime", expected), (
        f"asking {asked} s of a {_PARENT_S} s session gave {code!r}: {message!r}"
    )
    # Sent after the grant, the refusal can state no more than the session had left at the grant.
    assert 0 < int(stated) <= min(_PARENT_S, outlives + _GRANTED_S + _TOLERANCE_S), (
        f"the refusal states {stated} s remaining of a {_PARENT_S} s session that outlived "
        f"its {_GRANTED_S} s scoped credentials by {outlives:.0f} s"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
