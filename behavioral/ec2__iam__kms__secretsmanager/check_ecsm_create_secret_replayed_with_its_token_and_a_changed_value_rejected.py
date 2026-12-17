"""ecsm-create-secret-replayed-with-its-token-and-a-changed-value-rejected."""

from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsm-create-secret-replayed-with-its-token-and-a-changed-value-rejected"
GROUP = "reset-idempotency"
SERVICES = ["kms", "secretsmanager"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replaying CreateSecret with the same name and ClientRequestToken but a changed value is
    refused ResourceExistsException, because the token names an existing version; the stored
    value and its single version are untouched, while the byte-identical replay is accepted."""
    sm = ctx.client("secretsmanager")
    key = _new_key(ctx, CHECK)
    name = ctx.unique_name("sim2real-ecsm-tok-")
    token = str(uuid.uuid4())

    def create(value: str) -> dict:
        made = sm.create_secret(Name=name, SecretString=value, KmsKeyId=key["Arn"],
                                ClientRequestToken=token,
                                Tags=[{"Key": "sim2real", "Value": _TAG}])
        ctx.on_cleanup(lambda: _delete_secret(ctx, made["ARN"]))
        return made

    first = create("first-write")
    again = create("first-write")  # positive control: the identical replay is ignored
    assert (again["ARN"], again["VersionId"]) == (first["ARN"], token), (
        f"the identical replay returned {again['ARN']!r} {again['VersionId']!r}")

    want = ("ResourceExistsException",
            f"You can't use ClientRequestToken {token} because that value is already in use for a "
            f"version of secret {first['ARN']}.")
    got = _refusal(lambda: create("second-write"))
    assert got == want, f"the token replayed with a changed value was answered {got!r}, expected {want!r}"
    value = sm.get_secret_value(SecretId=first["ARN"])
    assert (value["VersionId"], value["SecretString"]) == (token, "first-write"), (
        f"the refused replay changed the secret: {value['VersionId']!r} {value['SecretString']!r}")
    versions = [v["VersionId"] for v in sm.list_secret_version_ids(SecretId=first["ARN"])["Versions"]]
    assert versions == [token], f"the refused replay must add no version: {versions!r}"


_TAG = "ecsm"


def _kms_tags() -> list[dict[str, str]]:
    """KMS spells tags TagKey/TagValue. A key's only handle is a server-minted id."""
    return [{"TagKey": "sim2real", "TagValue": _TAG}]


def _new_key(ctx, label: str) -> dict:
    """A symmetric CMK with the DEFAULT key policy (the account root delegated kms:*), so
    identity policies alone decide who may use it."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=f"sim2real {label}", Tags=_kms_tags())["KeyMetadata"]
    ctx.on_cleanup(lambda: _schedule_deletion(ctx, meta["KeyId"]))
    return meta


def _schedule_deletion(ctx, key_id: str) -> None:
    """7 days is the AWS minimum pending window; a key already pending deletion is clean."""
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
              "Tags": [{"Key": "sim2real", "Value": _TAG}]}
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
        Tags=[{"Key": "sim2real", "Value": _TAG}],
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
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
