"""replica-read-denied-to-a-role-holding-decrypt-only-on-the-primary-region-key."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-read-denied-to-a-role-holding-decrypt-only-on-the-primary-region-key"
GROUP = "cross-service"
SERVICES = ["iam", "kms", "secretsmanager"]

_SYNC_BUDGET_S = 240.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded where a refusal was expected")


def _bounded(ctx, budget_s: float) -> float:
    left = ctx.time_left()
    return budget_s if left is None else max(1.0, min(budget_s, left - 20.0))


def _poll(ctx, read, done, what: str):
    deadline = time.monotonic() + _bounded(ctx, _SYNC_BUDGET_S)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(2)


def _until_permitted(fn, what: str):
    """Retry ``fn`` through IAM propagation: AccessDenied only, at most 10 attempts with backoff."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
                raise
            if attempt == 9:
                raise AssertionError(f"{what} stayed denied: {exc.response['Error']!r}") from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} never ran")


def _secret_or_none(sm, secret_id):
    try:
        return sm.describe_secret(SecretId=secret_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_secret(ctx, primary, replica_sm, name, replica_region):
    """Remove the replica and wait for it to go, then force-delete the primary and wait."""
    described = _secret_or_none(primary, name)
    if described is None:
        return
    if any(r["Region"] == replica_region for r in described.get("ReplicationStatus", [])):
        primary.remove_regions_from_replication(SecretId=name, RemoveReplicaRegions=[replica_region])
    _poll(ctx, lambda: _secret_or_none(replica_sm, name), lambda v: v is None, "replica removal")
    primary.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    _poll(ctx, lambda: _secret_or_none(primary, name), lambda v: v is None, "secret deletion")


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _reader_policy(ctx, name, key_arns):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "secretsmanager:GetSecretValue",
                    "Resource": f"arn:aws:secretsmanager:*:{ctx.account}:secret:{name}-*",
                },
                {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": key_arns},
            ],
        }
    )


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A replica secret is decrypted with its own Region's key, not the primary's.

    Decrypt on the primary key alone reads the primary but is refused at the replica, and
    granting the replica key lets the same read succeed.
    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html
    """
    # The replica Region must differ from the run Region; us-east-1 is the default second Region.
    replica_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    iam, sts = ctx.client("iam"), ctx.client("sts")
    kms = ctx.client("kms")
    replica_kms = ctx.client("kms", region=replica_region)
    sm = ctx.client("secretsmanager")
    replica_sm = ctx.client("secretsmanager", region=replica_region)
    name = ctx.unique_name("sim2real-xsvc-rd")
    tag = [{"TagKey": "sim2real", "TagValue": CHECK}]

    key_arn = kms.create_key(
        Description=f"{name} primary", MultiRegion=True, Tags=tag
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    replica_arn = kms.replicate_key(
        KeyId=key_arn, ReplicaRegion=replica_region, Description=f"{name} replica", Tags=tag
    )["ReplicaKeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda k=replica_arn: replica_kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )

    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="reader", PolicyDocument=_reader_policy(ctx, name, [key_arn])
    )

    _poll(
        ctx,
        lambda: replica_kms.describe_key(KeyId=replica_arn)["KeyMetadata"]["KeyState"],
        lambda s: s == "Enabled",
        "the replica key becoming Enabled",
    )
    sm.create_secret(
        Name=name,
        SecretString="replicated-value",
        KmsKeyId=key_arn,
        AddReplicaRegions=[{"Region": replica_region, "KmsKeyId": replica_arn}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_secret(ctx, sm, replica_sm, name, replica_region))

    def _replica_state():
        rows = sm.describe_secret(SecretId=name).get("ReplicationStatus", [])
        state = [r["Status"] for r in rows if r["Region"] == replica_region]
        if state == ["Failed"]:
            raise AssertionError(f"replication to {replica_region} failed: {rows!r}")
        return state

    _poll(ctx, _replica_state, lambda s: s == ["InSync"], "replication reaching InSync")

    creds = _until_permitted(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="reader")["Credentials"],
        "AssumeRole",
    )
    as_role = {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }
    role_sm = ctx.client("secretsmanager", creds=as_role)
    role_replica_sm = ctx.client("secretsmanager", region=replica_region, creds=as_role)

    primary_read = _until_permitted(
        lambda: role_sm.get_secret_value(SecretId=name)["SecretString"], "the primary read"
    )
    assert primary_read == "replicated-value", f"the primary read gave {primary_read!r}"

    got = _error(lambda: role_replica_sm.get_secret_value(SecretId=name))
    assert got == ("AccessDeniedException", "Access to KMS is not allowed"), (
        f"the replica read without Decrypt on the replica key answered {got!r}"
    )
    assert replica_sm.describe_secret(SecretId=name)["KmsKeyId"] == replica_arn, (
        "the replica does not report the replica-Region key"
    )

    iam.put_role_policy(
        RoleName=name,
        PolicyName="reader",
        PolicyDocument=_reader_policy(ctx, name, [key_arn, replica_arn]),
    )
    replica_read = _until_permitted(
        lambda: role_replica_sm.get_secret_value(SecretId=name)["SecretString"],
        "the replica read once the replica key is granted",
    )
    assert replica_read == "replicated-value", f"the replica read gave {replica_read!r}"

    _drop_secret(ctx, sm, replica_sm, name, replica_region)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
