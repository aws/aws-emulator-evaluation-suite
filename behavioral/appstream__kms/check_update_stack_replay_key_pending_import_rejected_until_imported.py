"""update-stack-replay-key-pending-import-rejected-until-imported."""
from __future__ import annotations

import json
import os
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from behavioral_harness import tags

CHECK = 'update-stack-replay-key-pending-import-rejected-until-imported'
GROUP = 'agent-access-encryption'
SERVICES = ['appstream', 'kms']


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


def _refused(fn) -> tuple[str, str]:
    """The error ``fn`` raises as ``(code, message)``; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _new_key(ctx, kms, label: str, origin: str) -> str:
    arn = kms.create_key(
        Description=f"sim2real-xsvc {CHECK} {label}",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Origin=origin,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda k=arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return arn


def _import_material(kms, key_arn: str) -> None:
    """Wrap 256 fresh bits under the key's import public key and import them."""
    params = kms.get_parameters_for_import(
        KeyId=key_arn, WrappingAlgorithm="RSAES_OAEP_SHA_256", WrappingKeySpec="RSA_2048"
    )
    public = serialization.load_der_public_key(params["PublicKey"])
    wrapped = public.encrypt(
        os.urandom(32),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    kms.import_key_material(
        KeyId=key_arn,
        ImportToken=params["ImportToken"],
        EncryptedKeyMaterial=wrapped,
        ExpirationModel="KEY_MATERIAL_DOES_NOT_EXPIRE",
    )


def _replay(bucket: str, key_arn: str) -> dict:
    return {
        "Settings": [
            {"AgentAction": "COMPUTER_VISION", "Permission": "ENABLED"},
            {"AgentAction": "COMPUTER_INPUT", "Permission": "DISABLED"},
        ],
        "ScreenResolution": "W_1280xH_720",
        "ScreenImageFormat": "JPEG",
        "S3BucketArn": f"arn:aws:s3:::{bucket}",
        "ReplaySessionEnabled": True,
        "KmsKeyArn": key_arn,
    }


def _held_key(appstream, stack: str):
    found = appstream.describe_stacks(Names=[stack])["Stacks"]
    assert len(found) == 1, f"DescribeStacks for one name returned {len(found)} stacks"
    return found[0].get("AgentAccessConfig", {}).get("KmsKeyArn")


def _delete_stack(appstream, stack: str) -> None:
    appstream.delete_stack(Name=stack)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            appstream.describe_stacks(Names=[stack])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stack {stack} still described a minute after DeleteStack")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateStack refuses a replay key still awaiting its key material and the stack keeps its
    key; once material is imported the identical update succeeds and the stack holds the new key.

    Reference: https://docs.aws.amazon.com/appstream2/latest/developerguide/agent-access-replay-session-encryption.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    appstream = ctx.client("appstream")
    stack = ctx.unique_name("sim2real-xsvc-stk-")
    bucket = ctx.unique_name("sim2real-xsvc-rec-").lower()

    first_key = _new_key(ctx, kms, "first", "AWS_KMS")
    second_key = _new_key(ctx, kms, "second", "EXTERNAL")

    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appstream.amazonaws.com"},
            "Action": "s3:ListBucket",
            "Resource": f"arn:aws:s3:::{bucket}",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))

    appstream.create_stack(
        Name=stack, AgentAccessConfig=_replay(bucket, first_key), Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(_teardown(lambda s=stack: _delete_stack(appstream, s), "ResourceNotFoundException"))
    initial = _held_key(appstream, stack)
    assert initial == first_key, f"the new stack holds replay key {initial!r}, not its first key"

    state = kms.describe_key(KeyId=second_key)["KeyMetadata"]["KeyState"]
    assert state == "PendingImport", f"a key created with no material reads {state!r}"

    def switch():
        return appstream.update_stack(Name=stack, AgentAccessConfig=_replay(bucket, second_key))

    got = _refused(switch)

    def awaiting(answer: tuple[str, str]) -> bool:
        code, message = answer
        return (code == "InvalidParameterCombinationException" and "PendingImport" in message
                and "Enabled state" in message and second_key in message)

    assert awaiting(got), f"UpdateStack to a key awaiting its material answered {got!r}"
    kept = _held_key(appstream, stack)
    assert kept == first_key, f"after the refused update the stack holds {kept!r}, not its first key"

    _import_material(kms, second_key)
    state = kms.describe_key(KeyId=second_key)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"after ImportKeyMaterial the second key reads {state!r}"
    # The key's new state reaches every KMS host within seconds; retry only that refusal.
    for attempt in range(8):
        try:
            switch()
            break
        except ClientError as exc:
            still = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if not awaiting(still) or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    held = _held_key(appstream, stack)
    assert held == second_key, f"after the accepted update the stack holds {held!r}, not the second key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
