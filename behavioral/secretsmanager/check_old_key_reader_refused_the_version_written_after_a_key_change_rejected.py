"""old-key-reader-refused-the-version-written-after-a-key-change-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "old-key-reader-refused-the-version-written-after-a-key-change-rejected"
GROUP = "encryption"
SERVICES = ["secretsmanager"]

_LABEL = "old-key-reader-after-key-change"
_KMS_REFUSAL = ("AccessDeniedException", "Access to KMS is not allowed")
_VERSION_ID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


def _wait_cap(ctx, cap: float) -> float:
    """``cap`` seconds, shortened so the teardown keeps two minutes of the check's budget."""
    remaining = ctx.time_left()
    remaining = 900.0 if remaining is None else remaining
    return max(5.0, min(cap, remaining - 120.0))


def _outcome(fn):
    """('ok', response) on success, else (code, message) of the refusal."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _new_key(ctx, kms) -> str:
    meta = kms.create_key(
        Description="sim2real key for a secret written across a key change",
        Tags=[{"TagKey": "sim2real", "TagValue": _LABEL}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=meta["KeyId"]: _schedule_key_deletion(kms, kid))
    return meta["Arn"]


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Seven days is the shortest window; a refusal is accepted only for a key already pending."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _force_delete_secret(ctx, sm, arn: str) -> None:
    """Delete at once and wait for DescribeSecret to stop finding it before its keys go."""
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _wait_cap(ctx, 120.0)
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


def _delete_role(iam, role: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _role_credentials(ctx, role_arn: str) -> dict:
    """AssumeRole, retrying the AccessDenied a just-created trust policy answers at first."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _wait_cap(ctx, 120.0)
    for attempt in range(1, 11):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-oldkey")[
                "Credentials"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(min(2.0 * attempt, 10.0))
            continue
        return {
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        }
    raise AssertionError("the new role could not be assumed within ten attempts")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """After a key change the existing versions stay readable with the previous key, but a version
    written afterwards is encrypted under the new key alone, so a previous-key reader is refused it.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/manage_update-encryption-key.html
    """
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")

    first_key = _new_key(ctx, kms)
    second_key = _new_key(ctx, kms)

    name = ctx.unique_name("sim2real-oldkey-")
    made = sm.create_secret(
        Name=name,
        SecretString="written-under-the-first-key",
        KmsKeyId=first_key,
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )
    arn = made["ARN"]
    ctx.on_cleanup(lambda a=arn: _force_delete_secret(ctx, sm, a))
    assert re.fullmatch(
        rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(name)}-[A-Za-z0-9]{{6}}",
        arn,
    ), f"CreateSecret answered an ARN of an unexpected form: {arn!r}"
    original = made["VersionId"]
    assert _VERSION_ID.fullmatch(original), (
        f"CreateSecret must answer a UUID-form VersionId, got {len(original)} chars"
    )

    role = ctx.unique_name("sim2real-oldkey-reader-")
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
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _delete_role(iam, r))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-with-the-first-key",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": arn},
                {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": first_key},
            ],
        }),
    )
    reader = ctx.client("secretsmanager", creds=_role_credentials(ctx, role_arn))

    # The role's identity policy reaches Secrets Manager and KMS some seconds after it is put.
    deadline = time.monotonic() + _wait_cap(ctx, 120.0)
    while True:
        status, body = _outcome(lambda: reader.get_secret_value(SecretId=arn))
        if status == "ok" or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert status == "ok", f"the first-key reader must read the secret, got {(status, body)!r}"
    assert (body["VersionId"], body["SecretString"]) == (original, "written-under-the-first-key"), (
        f"before the key change AWSCURRENT read as {(body['VersionId'], body['SecretString'])!r}"
    )

    sm.update_secret(SecretId=arn, KmsKeyId=second_key)
    assert sm.describe_secret(SecretId=arn).get("KmsKeyId") == second_key, (
        "DescribeSecret must name the second key after UpdateSecret changed it"
    )
    status, body = _outcome(lambda: reader.get_secret_value(SecretId=arn))
    assert status == "ok", (
        f"the version that existed at the key change must stay readable with the first key, "
        f"got {(status, body)!r}"
    )
    assert body["VersionId"] == original, (
        f"a key change alone must not move AWSCURRENT: the version read matches the "
        f"created one: {body['VersionId'] == original!r}"
    )

    later = sm.put_secret_value(SecretId=arn, SecretString="written-under-the-second-key")
    latest = later["VersionId"]
    assert _VERSION_ID.fullmatch(latest), (
        f"PutSecretValue must answer a UUID-form VersionId, got {len(latest)} chars"
    )
    assert latest != original, "PutSecretValue must mint a new version id"
    admin_view = sm.get_secret_value(SecretId=arn)
    assert (admin_view["VersionId"], admin_view["SecretString"]) == (
        latest, "written-under-the-second-key"
    ), f"AWSCURRENT must be the new write, read {admin_view['VersionId'] == latest!r} for the id"

    deadline = time.monotonic() + _wait_cap(ctx, 60.0)
    while True:
        refused = _outcome(lambda: reader.get_secret_value(SecretId=arn))
        if refused[0] != "ok" or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert refused == _KMS_REFUSAL, (
        f"the version written after the key change is under the second key only, so the "
        f"first-key reader must be refused {_KMS_REFUSAL!r}, got "
        f"{refused if refused[0] != 'ok' else ('ok', refused[1]['VersionId'] == latest)!r}"
    )

    status, body = _outcome(
        lambda: reader.get_secret_value(SecretId=arn, VersionStage="AWSPREVIOUS")
    )
    assert status == "ok", (
        f"the demoted version stays readable with the first key, got {(status, body)!r}"
    )
    assert (body["VersionId"], body["SecretString"]) == (original, "written-under-the-first-key"), (
        f"AWSPREVIOUS must be the original write, read {body['SecretString']!r}"
    )
    assert "AWSPREVIOUS" in body.get("VersionStages", []), (
        f"the demoted version must report AWSPREVIOUS, got {body.get('VersionStages')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
