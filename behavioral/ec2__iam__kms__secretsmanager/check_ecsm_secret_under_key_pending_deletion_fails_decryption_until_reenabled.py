"""ecsm-secret-under-key-pending-deletion-fails-decryption-until-reenabled."""

from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsm-secret-under-key-pending-deletion-fails-decryption-until-reenabled"
GROUP = "kms-key-state"
SERVICES = ["kms", "secretsmanager"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Under a CMK pending deletion, an authorized read fails DecryptionFailure and a write
    EncryptionFailure while DescribeSecret works; after CancelKeyDeletion the Disabled key still
    fails the read, and EnableKey makes the original plaintext readable again.
    """
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")
    key = _new_key(ctx, CHECK)
    secret = _new_secret(ctx, "sim2real-ecsm-pending-", "survives", key["Arn"])
    assert sm.get_secret_value(SecretId=secret)["SecretString"] == "survives", (
        f"expected 'survives', got {sm.get_secret_value(SecretId=secret)['SecretString']!r}")

    kms.schedule_key_deletion(KeyId=key["KeyId"], PendingWindowInDays=7)
    state = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"]
    assert state == "PendingDeletion", f"the key reads {state!r}"
    code, message = _refusal(lambda: sm.get_secret_value(SecretId=secret))
    expected = _relayed_kms_message("decrypt", key["Arn"], _PENDING, message)
    assert (code, message) == ("DecryptionFailure", expected), (
        f"reading under a key pending deletion must be DecryptionFailure {expected!r}, got "
        f"{code!r}: {message!r}")
    code, message = _refusal(lambda: sm.put_secret_value(SecretId=secret, SecretString="nope"))
    expected = _relayed_kms_message("encrypt", key["Arn"], _PENDING, message)
    assert (code, message) == ("EncryptionFailure", expected), (
        f"writing under a key pending deletion must be EncryptionFailure {expected!r}, got "
        f"{code!r}: {message!r}")
    assert sm.describe_secret(SecretId=secret)["KmsKeyId"] == key["Arn"], (
        f"expected key['Arn'], got {sm.describe_secret(SecretId=secret)['KmsKeyId']!r}")
    assert len(sm.list_secret_version_ids(SecretId=secret)["Versions"]) == 1, (
        f"expected 1, got {len(sm.list_secret_version_ids(SecretId=secret)['Versions'])!r}")

    kms.cancel_key_deletion(KeyId=key["KeyId"])
    # DescribeKey, and Secrets Manager's own KMS calls, read the cancelled state after a delay.
    state = _poll(lambda: kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"],
                  lambda s: s != "PendingDeletion", description="DescribeKey after CancelKeyDeletion")
    assert state == "Disabled", f"CancelKeyDeletion must leave the key Disabled, got {state!r}"
    code, message = _poll(lambda: _refusal(lambda: sm.get_secret_value(SecretId=secret)),
                          lambda r: _PENDING[1] not in r[1],
                          description="GetSecretValue no longer reporting the key pending deletion")
    expected = _relayed_kms_message("decrypt", key["Arn"], _DISABLED, message)
    assert (code, message) == ("DecryptionFailure", expected), (
        f"under a Disabled key the read must be DecryptionFailure {expected!r}, got {code!r}: "
        f"{message!r}")

    kms.enable_key(KeyId=key["KeyId"])
    back = _poll(lambda: _secret_or_code(sm, secret), lambda o: o[0] == "OK",
                 description="GetSecretValue after EnableKey")
    assert back[0] == "OK", f"after EnableKey the read must succeed, got {back!r}"
    assert back[1] == "survives", f"expected 'survives', got {back[1]!r}"


#: (KMS error code, how Secrets Manager names the key state) for the two refusing states.
_PENDING = ("KMSInvalidStateException", "pending deletion")
_DISABLED = ("DisabledException", "disabled")


def _relayed_kms_message(verb: str, key_arn: str, state: tuple[str, str], actual: str) -> str:
    """The exact message Secrets Manager returns when KMS refuses the secret's key in ``state``.
    The embedded KMS request id is taken from the actual message and must parse as a UUID."""
    kms_code, phrase = state
    _, _, tail = actual.partition("; Request ID: ")
    request_id = tail[:36]
    try:
        uuid.UUID(request_id)
    except ValueError:
        request_id = "<a KMS request id>"
    return (
        f"Secrets Manager can't {verb} the secret value: {key_arn} is {phrase}. (Service: AWSKMS; "
        f"Status Code: 400; Error Code: {kms_code}; Request ID: {request_id}; Proxy: null)"
    )


_SCENARIO = "ec-secrets-manager-exit-code-error"


def _kms_tags() -> list[dict[str, str]]:
    """KMS spells tags TagKey/TagValue. A key's only handle is a server-minted id, so the tag is
    what lets a leftover be found."""
    return [{"TagKey": "sim2real", "TagValue": _SCENARIO}]


def _new_key(ctx, label: str) -> dict:
    """A symmetric CMK with the DEFAULT key policy (the account root delegated kms:*), which is
    what CDK's kms.Key synthesises: identity policies alone then decide who may use it."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=f"sim2real {label}", Tags=_kms_tags())["KeyMetadata"]
    ctx.on_cleanup(lambda: _schedule_deletion(ctx, meta["KeyId"]))
    return meta


def _schedule_deletion(ctx, key_id: str) -> None:
    """7 days is the AWS minimum pending window."""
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
            raise RuntimeError(f"schedule_key_deletion({key_id}) failed: {exc}") from exc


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
            raise RuntimeError(f"delete_secret({arn}) failed: {exc}") from exc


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
            raise RuntimeError(f"could not delete role {name}: {exc}") from exc


def _put_policy(ctx, role: str, policy: str, statements: list[dict]) -> None:
    ctx.client("iam").put_role_policy(
        RoleName=role, PolicyName=policy,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))


#: Secrets Manager read, and nothing on KMS.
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


def _secret_or_code(sm, arn: str) -> tuple[str, str | None]:
    """("OK", the secret string) from one GetSecretValue, else (the AWS error code, None). Grade the
    value this read returned: a second read can still meet the key as it was before the change."""
    try:
        return "OK", sm.get_secret_value(SecretId=arn)["SecretString"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], None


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
