"""previous-key-reader-after-a-key-change-is-denied-the-version-written-under-the-new-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "previous-key-reader-after-a-key-change-is-denied-the-version-written-under-the-new-key"
GROUP = "key-change"
SERVICES = ["kms", "secretsmanager"]

_BEFORE = "written-under-the-first-key"
_AFTER = "written-under-the-second-key"
_KMS_REFUSAL = "Access to KMS is not allowed"


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure but the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_key(ctx, kms, purpose: str) -> str:
    """A symmetric key of this check, scheduled for deletion as one of the last cleanups."""
    meta = kms.create_key(Description=f"sim2real-xsvc {purpose}",
                          Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]

    def retire(key_id=meta["KeyId"]) -> None:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            if exc.response["Error"]["Code"] == "KMSInvalidStateException" and kms.describe_key(
                    KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
            raise

    ctx.on_cleanup(retire)
    return meta["Arn"]


def _purge_secret(sm, arn: str, budget_s: float = 60.0) -> None:
    """Delete the secret without recovery and wait until DescribeSecret no longer finds it."""
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sm.describe_secret(SecretId=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the secret is still described {budget_s}s after its delete")
        time.sleep(2)


def _policy(secret_arn: str, key_arns: list[str]) -> str:
    """GetSecretValue on the one secret and kms:Decrypt on exactly the listed keys."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn},
        {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arns},
    ]})


def _session(ctx, role_arn: str) -> dict:
    """Credentials of the role, retried while the new role is not yet assumable."""
    sts = ctx.client("sts")
    delay = 1.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="previous-key-reader")[
                "Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _settle(ctx, call, accept, what: str, cap_s: float = 120.0):
    """Repeat ``call`` until ``accept(outcome)``; a refusal is the outcome (code, message)."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(cap_s, left - 60.0))
    while True:
        try:
            outcome = call()
        except ClientError as exc:
            outcome = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        if accept(outcome):
            return outcome
        if time.monotonic() > deadline:
            shown = outcome if isinstance(outcome, tuple) else sorted(outcome)
            raise AssertionError(f"{what} never settled; last outcome {shown!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """After UpdateSecret moves a secret to a new key, a reader allowed kms:Decrypt only on the old
    key still reads the existing version but is refused AccessDenied for a version written later,
    until it is also allowed the new key.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html
    """
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    old_key = _new_key(ctx, kms, "first key")
    new_key = _new_key(ctx, kms, "second key")

    secret = sm.create_secret(Name=ctx.unique_name("sim2real-xsvc-keymove-"), KmsKeyId=old_key,
                              SecretString=_BEFORE, Tags=tag)
    ctx.on_cleanup(lambda a=secret["ARN"]: _purge_secret(sm, a))
    arn, v1 = secret["ARN"], secret["VersionId"]
    assert arn.split(":")[3:6] == [ctx.region, ctx.account, "secret"], (
        f"CreateSecret answered an ARN of another shape: {arn.split(':')[3:6]!r}")

    role_name = ctx.unique_name("sim2real-xsvc-keymove-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{old_key.split(':')[1]}:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=trust,
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="reader",
                        PolicyDocument=_policy(arn, [old_key]))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="reader"),
        "NoSuchEntity"))
    reader = ctx.client("secretsmanager", creds=_session(ctx, role_arn))

    first = _settle(ctx, lambda: reader.get_secret_value(SecretId=arn),
                    lambda o: not isinstance(o, tuple), "the reader's first read")
    assert (first["VersionId"], first["SecretString"]) == (v1, _BEFORE), (
        f"the reader read back {first['SecretString']!r} before the key change")

    sm.update_secret(SecretId=arn, KmsKeyId=new_key)
    _settle(ctx, lambda: sm.describe_secret(SecretId=arn),
            lambda o: not isinstance(o, tuple) and o.get("KmsKeyId") == new_key,
            "DescribeSecret naming the second key")

    kept = reader.get_secret_value(SecretId=arn)
    assert (kept["VersionId"], kept["SecretString"]) == (v1, _BEFORE), (
        f"after the key change the old-key reader read {kept['SecretString']!r}")

    v2 = sm.put_secret_value(SecretId=arn, SecretString=_AFTER)["VersionId"]
    assert v2 != v1 and len(v2) >= 32, "PutSecretValue did not mint a new version id"
    # The new version becomes AWSCURRENT for every reader eventually; wait for its refusal.
    got = _settle(ctx, lambda: reader.get_secret_value(SecretId=arn),
                  lambda o: isinstance(o, tuple) or o["VersionId"] != v1,
                  "the reader reaching the version written under the second key")
    assert got == ("AccessDeniedException", _KMS_REFUSAL), (
        f"the old-key reader reading the version written under the second key got {got!r}")
    prior = _settle(ctx, lambda: reader.get_secret_value(SecretId=arn, VersionStage="AWSPREVIOUS"),
                    lambda o: not isinstance(o, tuple), "the reader's AWSPREVIOUS read")
    assert (prior["VersionId"], prior["SecretString"]) == (v1, _BEFORE), (
        f"the old-key reader's AWSPREVIOUS read returned {prior['SecretString']!r}")

    owner = _settle(ctx, lambda: sm.get_secret_value(SecretId=arn),
                    lambda o: not isinstance(o, tuple) and o["VersionId"] == v2,
                    "the owner's read of the new AWSCURRENT")
    assert (owner["VersionId"], owner["SecretString"]) == (v2, _AFTER), (
        f"the owner read AWSCURRENT as {owner['SecretString']!r}")

    iam.put_role_policy(RoleName=role_name, PolicyName="reader",
                        PolicyDocument=_policy(arn, [old_key, new_key]))
    now = _settle(ctx, lambda: reader.get_secret_value(SecretId=arn),
                  lambda o: not isinstance(o, tuple) and o["VersionId"] == v2,
                  "the read once both keys are allowed")
    assert (now["VersionId"], now["SecretString"]) == (v2, _AFTER), (
        f"with both keys allowed the reader read {now['SecretString']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
