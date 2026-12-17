"""ecsm-put-secret-value-with-decrypt-only-denied."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsm-put-secret-value-with-decrypt-only-denied"
GROUP = "kms-envelope-authorization"
SERVICES = ["iam", "kms", "secretsmanager", "sts"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Reading and writing a CMK-wrapped secret need DIFFERENT KMS actions: kms:Decrypt alone lets
    GetSecretValue succeed but refuses PutSecretValue with no new version, and kms:GenerateDataKey
    alone flips that, so no single grant covers both directions."""
    key = _new_key(ctx, CHECK)
    admin = ctx.client("secretsmanager")
    secret = _new_secret(ctx, "sim2real-ecsm-rw-", "v1", key["Arn"])
    role, role_arn = _new_role(ctx, "sim2real-ecsm-rw-")
    _put_policy(ctx, role, "secrets-rw", [
        {"Effect": "Allow", "Resource": "*",
         "Action": _SM_READ + ["secretsmanager:PutSecretValue"]}])
    _put_policy(ctx, role, "kms", [
        {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key["Arn"]}])
    sm = ctx.client("secretsmanager", creds=_assume(ctx, role_arn))

    read = _poll(lambda: _outcome(lambda: sm.get_secret_value(SecretId=secret)),
                 lambda o: o == "OK", description="GetSecretValue with kms:Decrypt")
    assert read == "OK", f"kms:Decrypt must suffice for the read, got {read!r}"

    got = _refusal(lambda: sm.put_secret_value(SecretId=secret, SecretString="v2"))
    want = ("AccessDeniedException", "Access to KMS is not allowed")
    assert got == want, (
        f"PutSecretValue with kms:Decrypt but no kms:GenerateDataKey must be refused with "
        f"{want!r}, got {got!r}")
    versions = admin.list_secret_version_ids(SecretId=secret)["Versions"]
    assert len(versions) == 1, f"the refused write must create no version: {versions!r}"
    assert admin.get_secret_value(SecretId=secret)["SecretString"] == "v1", (
        f"expected 'v1', got {admin.get_secret_value(SecretId=secret)['SecretString']!r}")

    _put_policy(ctx, role, "kms", [
        {"Effect": "Allow", "Action": "kms:GenerateDataKey", "Resource": key["Arn"]}])
    wrote = _poll(lambda: _outcome(lambda: sm.put_secret_value(SecretId=secret, SecretString="v2")),
                  lambda o: o == "OK", description="PutSecretValue with kms:GenerateDataKey")
    assert wrote == "OK", f"kms:GenerateDataKey must suffice for the write, got {wrote!r}"
    current = admin.get_secret_value(SecretId=secret)["SecretString"]
    assert current == "v2", f"AWSCURRENT after the write reads {current!r}, expected 'v2'"
    stages = sorted(tuple(v["VersionStages"])
                    for v in admin.list_secret_version_ids(SecretId=secret)["Versions"])
    assert stages == [("AWSCURRENT",), ("AWSPREVIOUS",)], f"version stages are {stages!r}"

    # GenerateDataKey alone does not decrypt: the read is now the refused direction.
    flipped = _poll(lambda: _outcome(lambda: sm.get_secret_value(SecretId=secret)),
                    lambda o: o != "OK", description="GetSecretValue once Decrypt is withdrawn")
    assert flipped == "AccessDeniedException", (
        f"with only kms:GenerateDataKey the read must be refused, got {flipped!r}")
    got = _refusal(lambda: sm.get_secret_value(SecretId=secret))
    want = ("AccessDeniedException", "Access to KMS is not allowed")
    assert got == want, (
        f"with only kms:GenerateDataKey the read must be refused with {want!r}, got {got!r}")


_SCENARIO = "ec-secrets-manager-exit-code-error"


def _kms_tags() -> list[dict[str, str]]:
    """KMS spells tags TagKey/TagValue. A key's only handle is a server-minted id."""
    return [{"TagKey": "sim2real", "TagValue": _SCENARIO}]


def _new_key(ctx, label: str) -> dict:
    """A symmetric CMK with the DEFAULT key policy (the account root delegated kms:*), which is
    what CDK's kms.Key synthesises: identity policies alone then decide who may use it."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=f"sim2real {label}", Tags=_kms_tags())["KeyMetadata"]
    ctx.on_cleanup(lambda: _schedule_deletion(ctx, meta["KeyId"]))
    return meta


def _schedule_deletion(ctx, key_id: str) -> None:
    """7 days is the AWS minimum pending window; the key is a declared leftover until then."""
    try:
        ctx.client("kms").schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "KMSInvalidStateException":
            try:
                _key_state = ctx.client("kms").describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            except Exception:
                raise exc
            if _key_state not in ("PendingDeletion", "PendingReplicaDeletion"):
                raise
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise


def _new_secret(ctx, prefix: str, value: str, key: str | None = None) -> str:
    """A secret under ``key`` (any form KMS accepts), or under aws/secretsmanager when None."""
    kwargs = {"Name": ctx.unique_name(prefix), "SecretString": value,
              "Tags": [{"Key": "sim2real", "Value": _SCENARIO}]}
    if key is not None:
        kwargs["KmsKeyId"] = key
    arn = ctx.client("secretsmanager").create_secret(**kwargs)["ARN"]
    ctx.on_cleanup(lambda: _delete_secret(ctx, arn))
    return arn


def _delete_secret(ctx, arn: str) -> None:
    """ForceDeleteWithoutRecovery: a plain delete keeps the secret billable for 7-30 days."""
    try:
        ctx.client("secretsmanager").delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _new_role(ctx, prefix: str, trust: list[dict] | None = None) -> tuple[str, str]:
    """A role trusting the account root (so this check can assume it), or ``trust`` verbatim."""
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]
    statements = trust if trust is not None else [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
         "Action": "sts:AssumeRole"}]
    name = ctx.unique_name(prefix)
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    return name, role["Arn"]


def _delete_role(ctx, name: str) -> None:
    """Inline policies first: DeleteRole refuses a role that still has any (DeleteConflict)."""
    iam = ctx.client("iam")
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _put_policy(ctx, role: str, policy: str, statements: list[dict]) -> None:
    ctx.client("iam").put_role_policy(
        RoleName=role, PolicyName=policy,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))


#: The instance role's grant: Secrets Manager read, and nothing on KMS.
_SM_READ = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]


def _assume(ctx, role_arn: str) -> dict:
    """Session credentials for ``role_arn``. A fresh role or trust edit is not assumable for some
    seconds and no API reports when it becomes so, so retry the specific refusal, bounded."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + 90
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-ecsm")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _outcome(fn) -> str:
    """"OK" on success, else the AWS error code. "OK" is no AWS code, and every caller compares it
    against an exact expected value or feeds it to _poll, which raises on timeout."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of a call real AWS refuses; an unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


def _poll(probe, predicate, *, timeout_s=90.0, interval_s=3.0, description="condition"):
    """Bounded poll; RAISES on timeout. IAM, key-policy and grant changes are asynchronous and no
    API reports them effective, so every authorization flip is polled to its outcome."""
    deadline = time.monotonic() + timeout_s
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)
        last = probe()
    return last


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
