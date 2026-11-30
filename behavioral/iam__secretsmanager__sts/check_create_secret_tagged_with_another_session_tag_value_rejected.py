"""create-secret-tagged-with-another-session-tag-value-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-tagged-with-another-session-tag-value-rejected"
GROUP = "abac"
SERVICES = ["iam", "secretsmanager", "sts"]

_KEY = "owner-unit"
_WARMUP_ATTEMPTS = 10


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes mean it is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _forget(sm, name):
    """Force-delete the secret called ``name`` if it exists."""
    return _gone(
        lambda: sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy allowing CreateSecret only when aws:RequestTag equals the caller's session tag refuses
    a secret tagged with another value and creates nothing, while the same session creates and tags
    a secret carrying its own value.
    """
    iam, sts, sm = ctx.client("iam"), ctx.client("sts"), ctx.client("secretsmanager")
    account = ctx.account
    unit, foreign = ctx.unique_name("unit-a-"), ctx.unique_name("unit-b-")

    role = ctx.unique_name("sim2real-xsvc-abac-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    same_unit = {"StringEquals": {f"aws:RequestTag/{_KEY}": f"${{aws:PrincipalTag/{_KEY}}}"}}
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "secretsmanager:CreateSecret", "Resource": "*",
             "Condition": same_unit},
            {"Effect": "Allow", "Action": "secretsmanager:TagResource", "Resource": "*",
             "Condition": same_unit},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="create-own-unit", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="create-own-unit"), "NoSuchEntity"
    ))

    for attempt in range(_WARMUP_ATTEMPTS):
        try:
            creds = sts.assume_role(
                RoleArn=role_arn, RoleSessionName="unit-writer",
                Tags=[{"Key": _KEY, "Value": unit}], DurationSeconds=900,
            )["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == _WARMUP_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    writer = ctx.client("secretsmanager", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    # Positive control first: the session's own value is accepted (bounded propagation wait).
    own = ctx.unique_name("sim2real-xsvc-abac-own-")
    ctx.on_cleanup(_forget(sm, own))
    for attempt in range(_WARMUP_ATTEMPTS):
        try:
            writer.create_secret(
                Name=own, SecretString="own-unit-value",
                Tags=[{"Key": _KEY, "Value": unit}, {"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            retry = exc.response["Error"]["Code"] in ("AccessDeniedException", "UnrecognizedClientException")
            if not retry or attempt == _WARMUP_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    own_tags = {t["Key"]: t["Value"] for t in sm.describe_secret(SecretId=own)["Tags"]}
    assert own_tags == {_KEY: unit, "sim2real": CHECK}, (
        f"the session's own secret carries tags {own_tags!r}"
    )
    held = sm.get_secret_value(SecretId=own)["SecretString"]
    assert held == "own-unit-value", f"the session's own secret holds {held!r}"

    other = ctx.unique_name("sim2real-xsvc-abac-other-")
    ctx.on_cleanup(_forget(sm, other))
    try:
        made = writer.create_secret(
            Name=other, SecretString="foreign-unit-value",
            Tags=[{"Key": _KEY, "Value": foreign}, {"Key": "sim2real", "Value": CHECK}],
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a secret tagged with another unit was created: {made.get('Name')!r}")
    expected = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{account}:assumed-role/{role}/unit-writer is not authorized to "
        f"perform: secretsmanager:CreateSecret on resource: {other} because no identity-based "
        "policy allows the secretsmanager:CreateSecret action",
    )
    assert got == expected, f"creating a secret tagged {_KEY}=<other unit> gave {got!r}"

    try:
        leaked = sm.describe_secret(SecretId=other)
    except ClientError as exc:
        absent = exc.response["Error"]["Code"]
    else:
        raise AssertionError(f"the refused secret exists with tags {leaked.get('Tags')!r}")
    assert absent == "ResourceNotFoundException", f"reading the refused secret gave {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
