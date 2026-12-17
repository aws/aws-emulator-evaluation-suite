"""scoped-credentials-duration-seconds-range-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-duration-seconds-range-rejected"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_SESSION_S = 900
_FLOOR = 1
_CEILING = 129600
_MARGIN_S = 120


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the request was accepted: {answer!r}")


def _while_denied(ctx, call, attempts: int = 8):
    """Retry ``call`` while it answers AccessDenied, as a freshly written grant does until it spreads."""
    pause = 1.0
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            left = 600.0 if left is None else left
            if exc.response["Error"]["Code"] != "AccessDenied" or n == attempts - 1 or left < pause + 60:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials refuses DurationSeconds 0 and 129601 with ValidationError naming the bound,
    issues credentials for 1 s, and judges 129600 against the session's lifetime instead
    (InsufficientSessionLifetime), so the range check admits both ends.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-behav-scdur-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "SameAccountCallers",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        MaxSessionDuration=3600,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role(name=role):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)

    allow = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["sts:GetScopedCredentials", "sts:GetCallerIdentity"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="narrow-own-session", PolicyDocument=json.dumps(allow))

    def _drop_inline(name=role):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="narrow-own-session")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_inline)

    assumed = _while_denied(
        ctx,
        lambda: sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName=ctx.unique_name("sim2real-scdur-"),
            DurationSeconds=_SESSION_S,
        ),
    )
    session = assumed["Credentials"]
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    # Out-of-range values never leave a validating SDK, so this client sends them as written.
    caller = ctx.client(
        "sts",
        config=Config(parameter_validation=False),
        creds={
            "aws_access_key_id": session["AccessKeyId"],
            "aws_secret_access_key": session["SecretAccessKey"],
            "aws_session_token": session["SessionToken"],
        },
    )

    # The lower bound itself is granted, as a duration-only scope that adds no policy layer.
    shortest = _while_denied(ctx, lambda: caller.get_scoped_credentials(DurationSeconds=_FLOOR))
    assert shortest["SessionInfo"]["Arn"] == session_arn, (
        f"scoped session ARN {shortest['SessionInfo']['Arn']!r}, calling session {session_arn!r}"
    )
    assert shortest["ScopedPoliciesCount"] == 0, f"ScopedPoliciesCount {shortest['ScopedPoliciesCount']!r}"
    ahead = (session["Expiration"] - shortest["Credentials"]["Expiration"]).total_seconds()
    assert ahead >= _SESSION_S - _MARGIN_S, (
        f"{_FLOOR} s scoped credentials expire only {ahead:.0f} s before their {_SESSION_S} s session"
    )

    below = _FLOOR - 1
    got = _refused(lambda: caller.get_scoped_credentials(DurationSeconds=below))
    want = (
        "ValidationError",
        f"1 validation error detected: Value '{below}' at 'durationSeconds' failed to satisfy "
        f"constraint: Member must have value greater than or equal to {_FLOOR}",
    )
    assert got == want, f"DurationSeconds {below}: expected {want!r}, got {got!r}"

    above = _CEILING + 1
    got = _refused(lambda: caller.get_scoped_credentials(DurationSeconds=above))
    want = (
        "ValidationError",
        f"1 validation error detected: Value '{above}' at 'durationSeconds' failed to satisfy "
        f"constraint: Member must have value less than or equal to {_CEILING}",
    )
    assert got == want, f"DurationSeconds {above}: expected {want!r}, got {got!r}"

    # The upper bound passes the range check and is refused only because no session lasts 36 hours.
    code, message = _refused(lambda: caller.get_scoped_credentials(DurationSeconds=_CEILING))
    words = message.split(" ")
    stated = words[-2] if len(words) >= 2 else ""
    assert stated.isdigit(), f"DurationSeconds {_CEILING}: {code!r} {message!r} states no remaining lifetime"
    expected = (
        "InsufficientSessionLifetime",
        "The requested DurationSeconds exceeds the remaining lifetime of the calling session. "
        f"Remaining session lifetime is {stated} seconds.",
    )
    assert (code, message) == expected, f"DurationSeconds {_CEILING}: expected {expected!r}, got {(code, message)!r}"
    assert 0 < int(stated) <= _SESSION_S, f"remaining lifetime {stated} s of a {_SESSION_S} s session"

    # Effect of the refusals: the calling session is still unscoped and keeps its own identity.
    me = caller.get_caller_identity()
    assert me["Arn"] == session_arn, f"caller ARN after refusals {me['Arn']!r}, expected {session_arn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
