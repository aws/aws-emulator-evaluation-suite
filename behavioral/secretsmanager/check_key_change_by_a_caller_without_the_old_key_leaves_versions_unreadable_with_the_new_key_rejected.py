"""key-change-by-a-caller-without-the-old-key-leaves-versions-unreadable-with-the-new-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-change-by-a-caller-without-the-old-key-leaves-versions-unreadable-with-the-new-key-rejected"
GROUP = "encryption"
SERVICES = ["secretsmanager"]

_MARK = "key-change-without-old-key"
_DENIED = ("AccessDeniedException", "Access to KMS is not allowed")
_VERSION_ID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


def _seconds(ctx, cap: float) -> float:
    """At most ``cap``, leaving the teardown two minutes of the budget."""
    budget = ctx.time_left()
    budget = 900.0 if budget is None else budget
    return max(5.0, min(cap, budget - 120.0))


def _try(fn):
    """('ok', response) or (code, message)."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _key(ctx, kms) -> str:
    meta = kms.create_key(
        Description="sim2real key for a key change by a limited caller",
        Tags=[{"TagKey": "sim2real", "TagValue": _MARK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda key_id=meta["KeyId"]: _pend_deletion(kms, key_id))
    return meta["Arn"]


def _pend_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _remove_secret(ctx, sm, arn: str) -> None:
    """ForceDeleteWithoutRecovery, then wait until the secret is gone so its keys outlive it."""
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        try:
            sm.describe_secret(SecretId=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the secret still describes after its forced delete")
        time.sleep(2.0)


def _remove_role(iam, role: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _assumed(ctx, role_arn: str) -> dict:
    """Session keys for the role; a fresh trust policy answers AccessDenied for some seconds."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _seconds(ctx, 120.0)
    for attempt in range(1, 11):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-limited")[
                "Credentials"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * attempt, 10.0))
            continue
        return {
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        }
    raise AssertionError("the role was not assumable within ten attempts")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A key change made by a caller who cannot decrypt with the previous key does not re-encrypt
    the existing versions, so the new key alone still cannot read them; a later write it can.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/manage_update-encryption-key.html
    """
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")

    previous_key = _key(ctx, kms)
    next_key = _key(ctx, kms)

    name = ctx.unique_name("sim2real-limitedrekey-")
    created = sm.create_secret(
        Name=name,
        SecretString="value-before-the-key-change",
        KmsKeyId=previous_key,
        Tags=[{"Key": "sim2real", "Value": _MARK}],
    )
    arn = created["ARN"]
    ctx.on_cleanup(lambda a=arn: _remove_secret(ctx, sm, a))
    assert re.fullmatch(
        rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(name)}-[A-Za-z0-9]{{6}}",
        arn,
    ), f"CreateSecret answered an ARN of an unexpected form: {arn!r}"
    version = created["VersionId"]
    assert _VERSION_ID.fullmatch(version), (
        f"CreateSecret must answer a UUID-form VersionId, got {len(version)} chars"
    )

    role = ctx.unique_name("sim2real-limitedrekey-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": _MARK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _remove_role(iam, r))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="change-to-and-read-with-the-next-key",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["secretsmanager:GetSecretValue", "secretsmanager:UpdateSecret"],
                    "Resource": arn,
                },
                {
                    "Effect": "Allow",
                    "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"],
                    "Resource": next_key,
                },
            ],
        }),
    )
    limited = ctx.client("secretsmanager", creds=_assumed(ctx, role_arn))

    # Wait for the identity policy: the refusal names secretsmanager until it has propagated,
    # then names KMS, because the only version is under the previous key.
    deadline = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        first = _try(lambda: limited.get_secret_value(SecretId=arn))
        if first == _DENIED or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert first == _DENIED, f"before any key change the role must be refused for KMS, got {first!r}"

    changed = _try(lambda: limited.update_secret(SecretId=arn, KmsKeyId=next_key))
    assert changed[0] == "ok", f"the role's UpdateSecret of KmsKeyId was refused: {changed!r}"
    assert changed[1]["ARN"] == arn, "UpdateSecret must answer the ARN of the secret it changed"
    assert "VersionId" not in changed[1], (
        f"a key change alone must mint no version, it answered {sorted(changed[1])!r}"
    )
    named = sm.describe_secret(SecretId=arn).get("KmsKeyId")
    assert named == next_key, f"DescribeSecret must name the next key, got {named!r}"

    after_limited = _try(lambda: limited.get_secret_value(SecretId=arn))
    assert after_limited == _DENIED, (
        f"the role could not decrypt the existing version to re-encrypt it, so it must still be "
        f"refused {_DENIED!r}, got "
        f"{after_limited if after_limited[0] != 'ok' else 'a successful read'!r}"
    )
    assert sm.get_secret_value(SecretId=arn)["VersionId"] == version, (
        "the version under the previous key must still read for a caller holding that key"
    )

    # A version written now is encrypted under the next key, which the role can use.
    written = sm.put_secret_value(SecretId=arn, SecretString="value-after-the-key-change")
    fresh = written["VersionId"]
    assert _VERSION_ID.fullmatch(fresh), (
        f"PutSecretValue must answer a UUID-form VersionId, got {len(fresh)} chars"
    )
    assert fresh != version, "PutSecretValue must mint a new version id"
    deadline = time.monotonic() + _seconds(ctx, 60.0)
    while True:
        status, body = _try(lambda: limited.get_secret_value(SecretId=arn))
        if (status == "ok" and body["VersionId"] == fresh) or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert status == "ok", (
        f"the role must read the version written under the next key, got {(status, body)!r}"
    )
    assert (body["VersionId"], body["SecretString"]) == (fresh, "value-after-the-key-change"), (
        f"AWSCURRENT must be the new write, read "
        f"{(body['VersionId'] == fresh, body['SecretString'])!r}"
    )
    stale = _try(lambda: limited.get_secret_value(SecretId=arn, VersionId=version))
    assert stale == _DENIED, (
        f"the version that was never re-encrypted must stay refused {_DENIED!r}, got "
        f"{stale if stale[0] != 'ok' else 'a successful read'!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
