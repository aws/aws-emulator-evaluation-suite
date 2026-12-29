"""name-condition-key-refuses-create-secret-outside-the-granted-prefix."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "name-condition-key-refuses-create-secret-outside-the-granted-prefix"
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


def _force_delete(sm, name: str):
    return _teardown(
        lambda: sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateSecret grant conditioned on secretsmanager:Name lets a role create a secret under the
    granted prefix and refuses any other name with AccessDeniedException, creating nothing.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_secretsmanager.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    prefix = ctx.unique_name("sim2real-smname-") + "/team/"
    allowed = f"{prefix}app-credential"
    outside = ctx.unique_name("sim2real-smname-") + "/other/app-credential"

    role = ctx.unique_name("sim2real-smname-")
    policy_name = "create-under-prefix"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, policy_name))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "secretsmanager:CreateSecret", "Resource": "*",
         "Condition": {"StringLike": {"secretsmanager:Name": f"{prefix}*"}}},
        {"Effect": "Allow", "Action": "secretsmanager:TagResource", "Resource": "*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps(grant))

    sts = ctx.client("sts")
    session = _with_backoff(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="prefix-creator")["Credentials"],
        {"AccessDenied"}, "AssumeRole on the new role")
    creds = {"aws_access_key_id": session["AccessKeyId"],
             "aws_secret_access_key": session["SecretAccessKey"],
             "aws_session_token": session["SessionToken"]}
    caller = _with_backoff(lambda: ctx.client("sts", creds=creds).get_caller_identity()["Arn"],
                           {"InvalidClientTokenId"}, "GetCallerIdentity with the new session")
    as_role = ctx.client("secretsmanager", creds=creds)
    tagging = [{"Key": "sim2real", "Value": CHECK}]

    # Both deletes are registered before the creates, so an unexpected success is still removed.
    ctx.on_cleanup(_force_delete(sm, allowed))
    ctx.on_cleanup(_force_delete(sm, outside))

    made = _with_backoff(
        lambda: as_role.create_secret(Name=allowed, SecretString="granted", Tags=tagging),
        {"AccessDeniedException"}, "CreateSecret under the granted prefix")
    assert made["Name"] == allowed, f"CreateSecret answered name {made['Name']!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(allowed)}-[A-Za-z0-9]{{6}}", made["ARN"]), (
        f"CreateSecret returned ARN {made['ARN']!r}"
    )
    described = sm.describe_secret(SecretId=allowed)
    assert described["ARN"] == made["ARN"], "the created secret's ARN differs between the two reads"

    refused = _refusal(
        lambda: as_role.create_secret(Name=outside, SecretString="refused", Tags=tagging))
    # A secret that does not exist yet is named in the refusal by the name the request gave.
    expected = (
        f"User: {caller} is not authorized to perform: secretsmanager:CreateSecret on resource: "
        f"{outside} because no "
        f"identity-based policy allows the secretsmanager:CreateSecret action"
    )
    assert refused == ("AccessDeniedException", expected), (
        f"CreateSecret outside the granted prefix gave {refused!r}"
    )
    absent = _refusal(lambda: sm.describe_secret(SecretId=outside))
    assert absent == ("ResourceNotFoundException", "Secrets Manager can't find the specified secret."), (
        f"the refused name read back as {absent!r}, so it was created"
    )
    still = sm.get_secret_value(SecretId=allowed)
    assert still["SecretString"] == "granted", (
        f"the granted secret read back {still['SecretString']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
