"""secret-id-condition-key-scopes-a-wildcard-grant-to-one-secret-rejected-for-another."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secret-id-condition-key-scopes-a-wildcard-grant-to-one-secret-rejected-for-another"
GROUP = "authorization"
SERVICES = ["secretsmanager"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, role: str, policy: str) -> None:
    """Remove the inline policy, then the role itself."""
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refused call; a call that succeeds raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _with_backoff(fn, retry_codes: set[str], what: str):
    """``fn()`` retried on ``retry_codes`` while new IAM state propagates; 10 attempts at most."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in retry_codes or attempt == 9:
                raise AssertionError(f"{what} still failed with {code!r} after propagation") from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} never succeeded")



@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A GetSecretValue grant on every resource, conditioned on secretsmanager:SecretId equal to one
    secret's ARN, serves that secret by ARN or by name and refuses a sibling secret.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_secretsmanager.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    secrets = {}
    for label in ("granted", "sibling"):
        name = ctx.unique_name(f"sim2real-smsid-{label}-")
        made = sm.create_secret(
            Name=name, SecretString=f"{label}-text",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(
            lambda a=made["ARN"]: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException"))
        assert made["Name"] == name, f"CreateSecret answered name {made['Name']!r} for {name!r}"
        assert re.fullmatch(
            rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
            rf"{re.escape(name)}-[A-Za-z0-9]{{6}}", made["ARN"]), (
            f"CreateSecret returned ARN {made['ARN']!r} for {name!r}"
        )
        secrets[label] = made
    granted_arn, granted_name = secrets["granted"]["ARN"], secrets["granted"]["Name"]
    sibling_arn = secrets["sibling"]["ARN"]
    assert granted_arn != sibling_arn, f"both secrets were answered with one ARN {granted_arn!r}"

    role = ctx.unique_name("sim2real-smsid-")
    policy_name = "read-one-secret-id"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, policy_name))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*",
        "Condition": {"StringEquals": {"secretsmanager:SecretId": granted_arn}}}]}
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps(grant))

    sts = ctx.client("sts")
    session = _with_backoff(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="one-secret-reader")["Credentials"],
        {"AccessDenied"}, "AssumeRole on the new role")
    creds = {"aws_access_key_id": session["AccessKeyId"],
             "aws_secret_access_key": session["SecretAccessKey"],
             "aws_session_token": session["SessionToken"]}
    caller = _with_backoff(lambda: ctx.client("sts", creds=creds).get_caller_identity()["Arn"],
                           {"InvalidClientTokenId"}, "GetCallerIdentity with the new session")
    as_role = ctx.client("secretsmanager", creds=creds)

    by_arn = _with_backoff(lambda: as_role.get_secret_value(SecretId=granted_arn),
                           {"AccessDeniedException"}, "GetSecretValue of the granted secret")
    assert (by_arn["ARN"], by_arn["SecretString"]) == (granted_arn, "granted-text"), (
        f"the granted read by ARN returned {by_arn['SecretString']!r}"
    )
    by_name = _with_backoff(lambda: as_role.get_secret_value(SecretId=granted_name),
                            {"AccessDeniedException"}, "GetSecretValue of the granted secret by name")
    assert (by_name["ARN"], by_name["SecretString"]) == (granted_arn, "granted-text"), (
        f"the granted read by name returned {by_name['SecretString']!r}"
    )

    sibling = _refusal(lambda: as_role.get_secret_value(SecretId=sibling_arn))
    expected = (
        f"User: {caller} is not authorized to perform: secretsmanager:GetSecretValue on "
        f"resource: {sibling_arn} because no identity-based policy allows the "
        f"secretsmanager:GetSecretValue action"
    )
    assert sibling == ("AccessDeniedException", expected), (
        f"GetSecretValue of the sibling secret gave {sibling!r}"
    )
    owner = sm.get_secret_value(SecretId=sibling_arn)
    assert owner["SecretString"] == "sibling-text", (
        f"the owner's read of the sibling returned {owner['SecretString']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
