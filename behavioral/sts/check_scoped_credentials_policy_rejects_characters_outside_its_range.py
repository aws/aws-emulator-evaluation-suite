"""scoped-credentials-policy-rejects-characters-outside-its-range."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-policy-rejects-characters-outside-its-range"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_PATTERN = "[\\u0009\\u000A\\u000D\\u0020-\\u00FF]+"


def _scope(label: str, *, ascii_only: bool) -> str:
    """A one-statement scope-down document whose condition value carries ``label``."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "sts:GetCallerIdentity",
            "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:RequestTag/marker": label}},
        }],
    }
    return json.dumps(doc, ensure_ascii=ascii_only)


def _refusal(call) -> tuple[str, str, int]:
    """Code, message and status of the error ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the policy was accepted, issuing keys {sorted(answer)!r}")


def _past_propagation(ctx, call, attempts: int = 8):
    """Run ``call``, waiting out AccessDenied while a fresh role or grant reaches STS."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            remaining = ctx.time_left()
            remaining = 300.0 if remaining is None else remaining
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == attempts - 1 or remaining < pause + 45:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _as_session(ctx, creds: dict):
    return ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials refuses a Policy holding a raw U+0100 as a ValidationError naming the
    pattern, and issues the same document with U+00FF, U+0001, or U+0100 written as a JSON escape.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetScopedCredentials.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-scope-chars-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    created = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]

    def _remove_role(name=role):
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_remove_role)

    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["sts:GetScopedCredentials", "sts:GetCallerIdentity"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="scope-own-session", PolicyDocument=json.dumps(grant))

    def _remove_grant(name=role):
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="scope-own-session")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_remove_grant)

    session_name = ctx.unique_name("sim2real-chars-")
    parent = _past_propagation(ctx, lambda: sts.assume_role(RoleArn=created["Arn"], RoleSessionName=session_name))
    session_arn = parent["AssumedRoleUser"]["Arn"]
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session_name}", (
        f"AssumeRole returned an ARN of {len(session_arn)} characters"
    )
    caller = _as_session(ctx, parent["Credentials"])

    # Legal neighbour at the top of the range: U+00FF sent as a raw character.
    top = _scope("ÿ", ascii_only=False)
    assert "ÿ" in top and "\\u00ff" not in top, f"document does not carry the raw character: {top!r}"
    issued = _past_propagation(ctx, lambda: caller.get_scoped_credentials(Policy=top))
    assert issued["ScopedPoliciesCount"] == 1, f"ScopedPoliciesCount {issued['ScopedPoliciesCount']!r}"
    seen = _as_session(ctx, issued["Credentials"]).get_caller_identity()["Arn"]
    assert seen == session_arn, "credentials issued for U+00FF resolve to another identity than the session"

    # One past the range: U+0100 sent as a raw character.
    above = _scope("Ā", ascii_only=False)
    got = _refusal(lambda: caller.get_scoped_credentials(Policy=above))
    want = (
        "ValidationError",
        f"1 validation error detected: Value '{above}' at 'policy' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_PATTERN}",
        400,
    )
    assert got == want, f"a raw U+0100 in Policy gave {got!r}, expected {want!r}"

    # AWS issues a document holding the C0 control character U+0001, which the published pattern
    # leaves out; only the code point above U+00FF is refused.
    control_issue = caller.get_scoped_credentials(Policy=_scope("a\u0001b", ascii_only=False))
    assert control_issue["ScopedPoliciesCount"] == 1, f"U+0001 document ScopedPoliciesCount {control_issue['ScopedPoliciesCount']!r}"
    # Legal neighbour of the refused value: U+0100 as a JSON escape keeps the wire text in range.
    escaped = _scope("Ā", ascii_only=True)
    assert "\\u0100" in escaped, f"document does not carry the escape: {escaped!r}"
    later = caller.get_scoped_credentials(Policy=escaped)
    assert later["ScopedPoliciesCount"] == 1, f"escaped document ScopedPoliciesCount {later['ScopedPoliciesCount']!r}"
    keys = {issued["Credentials"]["AccessKeyId"], control_issue["Credentials"]["AccessKeyId"], later["Credentials"]["AccessKeyId"]}
    assert len(keys) == 3, f"three issues returned {len(keys)} distinct access keys"
    again = _as_session(ctx, later["Credentials"]).get_caller_identity()["Arn"]
    assert again == session_arn, "credentials issued after the refusal resolve to another identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
