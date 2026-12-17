"""ecsm-get-secret-value-as-role-without-kms-decrypt-denied."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsm-get-secret-value-as-role-without-kms-decrypt-denied"
GROUP = "kms-envelope-authorization"
SERVICES = ["iam", "kms", "secretsmanager", "sts"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A role with secretsmanager:GetSecretValue but no kms:Decrypt on the secret's CMK is refused
    AccessDeniedException attributed to KMS, while DescribeSecret still succeeds for the same
    session; granting kms:Decrypt on exactly that key ARN makes the identical call succeed.
    """
    key = _new_key(ctx, CHECK)
    value = json.dumps({"certificate": "sim2real-cert", "privateKey": "sim2real-key"})
    secret = _new_secret(ctx, "sim2real-ecsm-cert-", value, key["Arn"])
    role, role_arn = _new_role(ctx, "sim2real-ecsm-helper-")
    _put_policy(ctx, role, "secrets-read", [
        {"Effect": "Allow", "Action": _SM_READ, "Resource": "*"}])
    sm = ctx.client("secretsmanager", creds=_assume(ctx, role_arn))

    # Barrier: the Secrets Manager half of the grant is live for this session.
    described = _poll(lambda: _outcome(lambda: sm.describe_secret(SecretId=secret)),
                      lambda o: o == "OK", description="DescribeSecret as the role")
    assert described == "OK", f"DescribeSecret as the role must succeed, got {described!r}"
    meta = _call(lambda: sm.describe_secret(SecretId=secret))
    assert meta.get("KmsKeyId") == key["Arn"], (
        f"the role sees the secret's key as {meta.get('KmsKeyId')!r}, expected {key['Arn']!r}")

    code, message = _refusal(lambda: sm.get_secret_value(SecretId=secret))
    assert code == "AccessDeniedException", (
        f"GetSecretValue with no kms:Decrypt on the CMK must be AccessDeniedException, got "
        f"{code!r}: {message!r}")
    # Observed on real AWS: Secrets Manager does not forward KMS's own AccessDeniedException
    # message (which would name the session and the key); it re-wraps the refusal as this fixed
    # string, distinct from the Secrets Manager grant it would use for its own missing permission.
    assert message == "Access to KMS is not allowed", (
        f"the refusal must attribute itself to KMS, not to the Secrets Manager grant: "
        f"expected 'Access to KMS is not allowed', got {message!r}")

    # Positive control: fix exactly the one missing thing, on exactly this key.
    _put_policy(ctx, role, "kms-decrypt", [
        {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key["Arn"]}])
    fixed = _poll(lambda: _outcome(lambda: sm.get_secret_value(SecretId=secret)),
                  lambda o: o == "OK", description="GetSecretValue after granting kms:Decrypt")
    assert fixed == "OK", f"kms:Decrypt on {key['Arn']!r} must unlock the read, got {fixed!r}"
    got = _call(lambda: sm.get_secret_value(SecretId=secret))["SecretString"]
    assert got == value, f"the unlocked read returned {got!r}, expected {value!r}"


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
_SESSION_NAME = "sim2real-ecsm"


def _assume(ctx, role_arn: str) -> dict:
    """Session credentials for ``role_arn``. A fresh role or trust edit is not assumable for some
    seconds and no API reports when it becomes so, so retry the specific refusal, bounded."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + 90
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION_NAME)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _call(fn, *, timeout_s=30.0, interval_s=2.0):
    """Freshly-assumed credentials can still read back as UnrecognizedClientException for a few
    seconds after assume_role itself succeeded, from AWS's own auth-cache propagation; retry only
    that specific token error, bounded, and let every other error through unchanged."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnrecognizedClientException" or (
                    time.monotonic() > deadline):
                raise
            time.sleep(interval_s)


def _outcome(fn) -> str:
    """"OK" on success, else the AWS error code. "OK" is no AWS code, and every caller compares it
    against an exact expected value or feeds it to _poll, which raises on timeout."""
    try:
        _call(fn)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of a call real AWS refuses; an unexpected SUCCESS raises."""
    try:
        result = _call(fn)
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
