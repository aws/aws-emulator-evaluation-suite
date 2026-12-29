"""description-condition-key-refuses-update-secret-without-the-granted-text."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "description-condition-key-refuses-update-secret-without-the-granted-text"
GROUP = "authorization"
SERVICES = ["secretsmanager"]
VERSION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _state(sm, arn: str) -> tuple:
    """(description, current version id, current value) as the owner reads them."""
    meta = sm.describe_secret(SecretId=arn)
    value = sm.get_secret_value(SecretId=arn)
    return meta.get("Description"), value["VersionId"], value["SecretString"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An UpdateSecret grant conditioned on secretsmanager:Description admits only the granted text;
    another description, or a value change with none, is refused and leaves the secret unchanged.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_secretsmanager.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    approved = "owned by the billing service"

    name = ctx.unique_name("sim2real-smdesc-")
    created = sm.create_secret(
        Name=name, SecretString="original-value",
        Description="unreviewed", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["ARN"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(name)}-[A-Za-z0-9]{{6}}", arn), f"CreateSecret returned ARN {arn!r}"
    assert VERSION_ID.fullmatch(created["VersionId"]), (
        f"CreateSecret returned version id {created['VersionId']!r}"
    )

    role = ctx.unique_name("sim2real-smdesc-")
    policy_name = "update-with-approved-description"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, policy_name))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "secretsmanager:UpdateSecret", "Resource": arn,
        "Condition": {"StringEquals": {"secretsmanager:Description": approved}}}]}
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps(grant))

    sts = ctx.client("sts")
    session = _with_backoff(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="description-editor")["Credentials"],
        {"AccessDenied"}, "AssumeRole on the new role")
    creds = {"aws_access_key_id": session["AccessKeyId"],
             "aws_secret_access_key": session["SecretAccessKey"],
             "aws_session_token": session["SessionToken"]}
    caller = _with_backoff(lambda: ctx.client("sts", creds=creds).get_caller_identity()["Arn"],
                           {"InvalidClientTokenId"}, "GetCallerIdentity with the new session")
    as_role = ctx.client("secretsmanager", creds=creds)

    _with_backoff(lambda: as_role.update_secret(SecretId=arn, Description=approved),
                  {"AccessDeniedException"}, "UpdateSecret with the granted description")
    granted = _state(sm, arn)
    for _ in range(10):  # the new description may reach the owner's read a moment later
        if granted[0] == approved:
            break
        time.sleep(1)
        granted = _state(sm, arn)
    assert granted ==(approved, created["VersionId"], "original-value"), (
        f"after the granted update the owner reads {granted!r}"
    )

    denied = (
        f"User: {caller} is not authorized to perform: secretsmanager:UpdateSecret on resource: "
        f"{arn} because no identity-based policy allows the secretsmanager:UpdateSecret action"
    )
    other_text = _refusal(lambda: as_role.update_secret(SecretId=arn, Description="anything else"))
    assert other_text == ("AccessDeniedException", denied), (
        f"UpdateSecret with another description gave {other_text!r}"
    )
    no_text = _refusal(lambda: as_role.update_secret(SecretId=arn, SecretString="replaced-value"))
    assert no_text == ("AccessDeniedException", denied), (
        f"UpdateSecret of the value with no description gave {no_text!r}"
    )
    after = _state(sm, arn)
    assert after == granted, f"the refused updates changed the secret from {granted!r} to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
