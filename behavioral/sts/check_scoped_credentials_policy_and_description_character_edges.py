"""scoped-credentials-policy-and-description-character-edges."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-policy-and-description-character-edges"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_POLICY_PATTERN = "[\\u0009\\u000A\\u000D\\u0020-\\u00FF]+"
_DESCRIPTION_PATTERN = "[\\u0009\\u000A\\u000D\\u0020-\\u007E\\u00A1-\\u00FF]*"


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


def _policy_with(char: str) -> str:
    """A valid scope-down policy whose condition value carries ``char``."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*",
         "Condition": {"StringLike": {"s3:prefix": f"reports{char}/*"}}},
    ]}, ensure_ascii=False)


def _as_client(ctx, creds: dict, **kwargs):
    return ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }, **kwargs)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials takes U+00FF in a policy and U+00A1 in a description, and refuses U+0100
    in the policy and U+00A0 in the description as pattern ValidationErrors."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-behav-scoped-chars-")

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

    assumed = _retry_denied(ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="chars-session"))
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role}/chars-session", (
        f"AssumeRole returned an assumed-role ARN of {len(session_arn)} chars"
    )
    caller = _as_client(ctx, assumed["Credentials"],
                        config=Config(parameter_validation=False, retries={"max_attempts": 1}))

    # U+00FF, the last character the policy pattern allows, is issued; the credentials keep the identity.
    legal = _retry_denied(ctx, lambda: caller.get_scoped_credentials(Policy=_policy_with("\u00ff")))
    assert legal["ScopedPoliciesCount"] == 1, f"ScopedPoliciesCount {legal['ScopedPoliciesCount']!r}"
    who = _as_client(ctx, legal["Credentials"]).get_caller_identity()
    assert who["Arn"] == session_arn, "the scoped credentials resolve to a different principal"

    bad_policy = _policy_with("\u0100")
    got = _refusal(lambda: caller.get_scoped_credentials(Policy=bad_policy))
    assert got == (
        "ValidationError",
        f"1 validation error detected: Value '{bad_policy}' at 'policy' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_POLICY_PATTERN}",
        400,
    ), f"a policy holding U+0100 gave {got[0]!r} ({got[2]}): {got[1]!r}"

    # U+00A1 opens the description's upper range; U+00A0 sits in the gap below it.
    described = caller.get_scoped_credentials(DurationSeconds=900, ScopedSessionDescription="audit\u00a1run")
    assert described["ScopedPoliciesCount"] == 0, f"ScopedPoliciesCount {described['ScopedPoliciesCount']!r}"
    who = _as_client(ctx, described["Credentials"]).get_caller_identity()
    assert who["Arn"] == session_arn, "the described scoped credentials resolve to a different principal"

    bad_description = "audit\u00a0run"
    got = _refusal(lambda: caller.get_scoped_credentials(
        DurationSeconds=900, ScopedSessionDescription=bad_description))
    assert got == (
        "ValidationError",
        f"1 validation error detected: Value '{bad_description}' at 'scopedSessionDescription' failed "
        f"to satisfy constraint: Member must satisfy regular expression pattern: {_DESCRIPTION_PATTERN}",
        400,
    ), f"a description holding U+00A0 gave {got[0]!r} ({got[2]}): {got[1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
