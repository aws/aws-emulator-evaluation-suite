"""get-secret-value-outside-the-decrypt-version-id-condition-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-secret-value-outside-the-decrypt-version-id-condition-denied"
GROUP = "encryption-context"
SERVICES = ["kms", "secretsmanager"]

_FIRST = "value-of-the-first-version"
_SECOND = "value-of-the-second-version"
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of a refused call; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {sorted(result)!r}")


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion counts only once read so."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _force_delete_secret(sm, arn: str, budget_s: float = 60.0) -> None:
    """Delete the secret at once and wait until it no longer describes, so its key can go after."""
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
            raise AssertionError(f"the secret still describes {budget_s}s after its forced delete")
        time.sleep(2)


def _reader_policy(secret_arn: str, key_arn: str, version_id: str) -> str:
    """GetSecretValue on one secret, kms:Decrypt only under that secret's context for one version."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn},
            {
                "Effect": "Allow",
                "Action": "kms:Decrypt",
                "Resource": key_arn,
                "Condition": {"StringEquals": {
                    "kms:EncryptionContext:SecretARN": secret_arn,
                    "kms:EncryptionContext:SecretVersionId": version_id,
                }},
            },
        ],
    })


def _assume(ctx, role_arn: str) -> dict:
    """Session credentials for the role, retried while a new role's trust is not yet visible."""
    sts = ctx.client("sts")
    delay = 1.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="version-scoped-reader")[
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


def _read_until(ctx, fn, ready, what: str, budget_s: float = 120.0):
    """Call ``fn`` until ``ready(outcome)``; outcome is the response or the (code, message) refusal."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 60.0))
    while True:
        try:
            outcome = fn()
        except ClientError as exc:
            outcome = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        if ready(outcome):
            return outcome
        if time.monotonic() > deadline:
            shown = outcome if isinstance(outcome, tuple) else sorted(outcome)
            raise AssertionError(f"{what} did not settle; last outcome {shown!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Secrets Manager decrypts each version under its own SecretVersionId encryption context, so a
    kms:Decrypt grant scoped to one version id reads that version and is refused AccessDenied for
    the other; moving the condition to the other id swaps which version is readable.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html
    """
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    key = kms.create_key(Description="sim2real-xsvc version-scoped decrypt",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    key_arn = key["Arn"]

    name = ctx.unique_name("sim2real-xsvc-verctx-")
    created = sm.create_secret(Name=name, KmsKeyId=key_arn, SecretString=_FIRST, Tags=tag)
    ctx.on_cleanup(lambda a=created["ARN"]: _force_delete_secret(sm, a))
    arn = created["ARN"]
    assert arn.split(":")[3:6] == [ctx.region, ctx.account, "secret"], (
        f"CreateSecret returned an ARN of another shape: region/account/type {arn.split(':')[3:6]!r}")
    first = created["VersionId"]
    second = sm.put_secret_value(SecretId=arn, SecretString=_SECOND)["VersionId"]
    assert len(first) >= 32 and len(second) >= 32 and first != second, (
        f"version ids are not two distinct ids: lengths {len(first)} and {len(second)}")

    role_name = ctx.unique_name("sim2real-xsvc-verctx-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{key_arn.split(':')[1]}:iam::{ctx.account}:root"}}]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=tag)["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="read",
                        PolicyDocument=_reader_policy(arn, key_arn, first))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="read"), "NoSuchEntity"))

    reader = ctx.client("secretsmanager", creds=_assume(ctx, role["Arn"]))

    # Positive control: the version named in the condition decrypts once the policy is in effect.
    prior = _read_until(
        ctx, lambda: reader.get_secret_value(SecretId=arn, VersionStage="AWSPREVIOUS"),
        lambda o: not isinstance(o, tuple), "the read of the granted version")
    assert (prior["VersionId"], prior["SecretString"]) == (first, _FIRST), (
        f"AWSPREVIOUS read back version-match={prior['VersionId'] == first} "
        f"value={prior['SecretString']!r}")

    # AWSCURRENT moves to the second version for every reader eventually; wait for its refusal.
    got = _read_until(
        ctx, lambda: reader.get_secret_value(SecretId=arn),
        lambda o: isinstance(o, tuple) or o["VersionId"] != first,
        "the read of AWSCURRENT outside the condition")
    assert got == ("AccessDeniedException", _KMS_REFUSAL), (
        f"reading AWSCURRENT outside the version condition gave {got!r}")
    code, message = _refusal(lambda: reader.get_secret_value(SecretId=arn, VersionId=second))
    assert (code, message) == ("AccessDeniedException", _KMS_REFUSAL), (
        f"reading the second version by id outside the condition gave {(code, message)!r}")

    want = {first: ["AWSPREVIOUS"], second: ["AWSCURRENT"]}
    stages = _read_until(ctx, lambda: sm.describe_secret(SecretId=arn),
                         lambda o: not isinstance(o, tuple) and o["VersionIdsToStages"] == want,
                         "the two versions' stages")["VersionIdsToStages"]
    assert stages == want, f"the versions hold stages {sorted(map(sorted, stages.values()))!r}"
    current = _read_until(ctx, lambda: sm.get_secret_value(SecretId=arn),
                          lambda o: not isinstance(o, tuple) and o["VersionId"] == second,
                          "the owner's AWSCURRENT read")
    assert (current["VersionId"], current["SecretString"]) == (second, _SECOND), (
        f"the owner's AWSCURRENT read returned {current['SecretString']!r}")

    iam.put_role_policy(RoleName=role_name, PolicyName="read",
                        PolicyDocument=_reader_policy(arn, key_arn, second))
    now = _read_until(
        ctx, lambda: reader.get_secret_value(SecretId=arn),
        lambda o: not isinstance(o, tuple) and o["VersionId"] == second,
        "the read of the newly granted version")
    assert (now["VersionId"], now["SecretString"]) == (second, _SECOND), (
        f"AWSCURRENT read back value {now['SecretString']!r} after the grant moved")
    old = _read_until(
        ctx, lambda: reader.get_secret_value(SecretId=arn, VersionStage="AWSPREVIOUS"),
        lambda o: isinstance(o, tuple), "the refusal of the no longer granted version")
    assert old == ("AccessDeniedException", _KMS_REFUSAL), (
        f"reading AWSPREVIOUS after the grant moved gave {old!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
