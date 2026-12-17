"""scoped-credentials-policy-length-and-duration-range-edges."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-policy-length-and-duration-range-edges"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_POLICY_MAX = 2048
_DURATION_MAX = 129600


def _refusal(call) -> tuple[str, str, int]:
    """Code, message and HTTP status of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(
        f"the request was accepted instead of refused: ScopedPoliciesCount "
        f"{answer.get('ScopedPoliciesCount')!r}"
    )


def _retry_denied(ctx, call, attempts: int = 8):
    """``call()``, repeated with backoff while a just-created role or grant still reads AccessDenied."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            left = 300.0 if left is None else left
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == attempts - 1 or left < 60:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _padded_policy(length: int) -> str:
    """A valid scope-down policy allowing GetCallerIdentity, padded with spaces to ``length`` characters."""
    body = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}]}, separators=(",", ":"))
    doc = body[:-1] + " " * (length - len(body)) + "}"
    assert len(doc) == length and json.loads(doc), f"padded policy is {len(doc)} characters"
    return doc


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials issues credentials for a 2,048-character policy and refuses 2,049 as a
    length ValidationError; DurationSeconds 129600 passes range validation, 129601 does not."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-behav-scoped-edge-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _delete_role(name=role):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_delete_role)
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"CreateRole returned an ARN of {len(role_arn)} chars"

    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="scope-own-session", PolicyDocument=json.dumps(grant))

    def _delete_grant(name=role):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="scope-own-session")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_delete_grant)

    assumed = _retry_denied(ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="edge-session"))
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role}/edge-session", (
        f"AssumeRole returned an assumed-role ARN of {len(session_arn)} chars"
    )
    creds = assumed["Credentials"]
    caller = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }, config=Config(parameter_validation=False, retries={"max_attempts": 1}))

    # The maximum policy length is issued, and the scoped credentials keep the session's identity.
    at_max = _retry_denied(ctx, lambda: caller.get_scoped_credentials(Policy=_padded_policy(_POLICY_MAX)))
    assert at_max["ScopedPoliciesCount"] == 1, f"ScopedPoliciesCount {at_max['ScopedPoliciesCount']!r}"
    assert at_max["SessionInfo"]["Arn"] == session_arn, "the scoped session ARN differs from the calling session"
    scoped = at_max["Credentials"]
    who = ctx.client("sts", creds={
        "aws_access_key_id": scoped["AccessKeyId"],
        "aws_secret_access_key": scoped["SecretAccessKey"],
        "aws_session_token": scoped["SessionToken"],
    }).get_caller_identity()
    assert who["Arn"] == session_arn, "the scoped credentials resolve to a different principal"

    over = _padded_policy(_POLICY_MAX + 1)
    got = _refusal(lambda: caller.get_scoped_credentials(Policy=over))
    assert got == (
        "ValidationError",
        f"1 validation error detected: Value '{over}' at 'policy' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_POLICY_MAX}",
        400,
    ), f"a {_POLICY_MAX + 1}-character policy gave {got[0]!r} ({got[2]}): {got[1][-120:]!r}"

    # The maximum duration passes range validation and then meets the one-hour session's lifetime.
    code, message, status = _refusal(lambda: caller.get_scoped_credentials(DurationSeconds=_DURATION_MAX))
    words = message.split(" ")
    remaining = words[-2] if len(words) > 1 else ""
    assert remaining.isdigit() and 0 < int(remaining) <= 3600, f"{code!r}: {message!r}"
    assert (code, message, status) == (
        "InsufficientSessionLifetime",
        "The requested DurationSeconds exceeds the remaining lifetime of the calling session. "
        f"Remaining session lifetime is {remaining} seconds.",
        400,
    ), f"DurationSeconds {_DURATION_MAX} gave {code!r} ({status}): {message!r}"

    got = _refusal(lambda: caller.get_scoped_credentials(DurationSeconds=_DURATION_MAX + 1))
    assert got == (
        "ValidationError",
        f"1 validation error detected: Value '{_DURATION_MAX + 1}' at 'durationSeconds' failed to "
        f"satisfy constraint: Member must have value less than or equal to {_DURATION_MAX}",
        400,
    ), f"DurationSeconds {_DURATION_MAX + 1} gave {got[0]!r} ({got[2]}): {got[1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
