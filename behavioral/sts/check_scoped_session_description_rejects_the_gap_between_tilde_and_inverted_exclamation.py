"""scoped-session-description-rejects-the-gap-between-tilde-and-inverted-exclamation."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-session-description-rejects-the-gap-between-tilde-and-inverted-exclamation"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_DESCRIPTION_PATTERN = "[\\u0009\\u000A\\u000D\\u0020-\\u007E\\u00A1-\\u00FF]*"
_NARROW = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}],
})


def _error_of(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; an issued credential fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the description was accepted: response keys {sorted(answer)!r}")


def _retry_denied(ctx, call, attempts: int = 8):
    """Repeat ``call`` while AccessDenied says a just-made role or grant has not reached STS."""
    wait = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            budget = ctx.time_left()
            budget = 300.0 if budget is None else budget
            final = attempt == attempts - 1 or budget < wait + 45
            if exc.response["Error"]["Code"] != "AccessDenied" or final:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    raise AssertionError("unreachable")


def _sts_for(ctx, creds: dict):
    return ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials refuses a ScopedSessionDescription holding U+007F or U+00A0, which its
    pattern skips, as a ValidationError, and issues credentials for U+007E and U+00A1 in that place.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role_name = ctx.unique_name("sim2real-scope-desc-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    role = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]

    def _delete_role(name=role_name):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_delete_role)

    permissions = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["sts:GetScopedCredentials", "sts:GetCallerIdentity"],
            "Resource": "*",
        }],
    })
    iam.put_role_policy(RoleName=role_name, PolicyName="describe-scoped", PolicyDocument=permissions)

    def _delete_permissions(name=role_name):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="describe-scoped")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_delete_permissions)

    session_name = ctx.unique_name("sim2real-desc-")
    assumed = _retry_denied(ctx, lambda: sts.assume_role(RoleArn=role["Arn"], RoleSessionName=session_name))
    identity = assumed["AssumedRoleUser"]["Arn"]
    session = _sts_for(ctx, assumed["Credentials"])

    # Last printable ASCII character, just below the gap.
    tilde = _retry_denied(
        ctx, lambda: session.get_scoped_credentials(Policy=_NARROW, ScopedSessionDescription="nightly~report")
    )
    assert tilde["ScopedPoliciesCount"] == 1, f"ScopedPoliciesCount {tilde['ScopedPoliciesCount']!r}"
    assert tilde["SessionInfo"]["Arn"] == identity, "SessionInfo.Arn differs from the calling session's ARN"

    # The refusal quotes U+007F back as the replacement character U+FFFD.
    cases = (
        ("U+007F", "nightly\u007freport", "nightly\ufffdreport"),
        ("U+00A0", "nightly\u00a0report", "nightly\u00a0report"),
    )
    for label, text, quoted in cases:
        got = _error_of(
            lambda t=text: session.get_scoped_credentials(Policy=_NARROW, ScopedSessionDescription=t)
        )
        want = (
            "ValidationError",
            f"1 validation error detected: Value '{quoted}' at 'scopedSessionDescription' failed to "
            f"satisfy constraint: Member must satisfy regular expression pattern: {_DESCRIPTION_PATTERN}",
        )
        assert got == want, f"a description holding {label} gave {got!r}, expected {want!r}"

    # First character above the gap, in the same place.
    above = session.get_scoped_credentials(Policy=_NARROW, ScopedSessionDescription="nightly\u00a1report")
    assert above["ScopedPoliciesCount"] == 1, f"ScopedPoliciesCount {above['ScopedPoliciesCount']!r}"
    assert above["Credentials"]["AccessKeyId"] != tilde["Credentials"]["AccessKeyId"], "two issues shared one key"
    resolved = _sts_for(ctx, above["Credentials"]).get_caller_identity()["Arn"]
    assert resolved == identity, "credentials issued for U+00A1 resolve to another identity than the session"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
