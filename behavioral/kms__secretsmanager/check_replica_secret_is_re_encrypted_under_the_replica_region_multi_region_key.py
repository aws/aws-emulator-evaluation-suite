"""replica-secret-is-re-encrypted-under-the-replica-region-multi-region-key."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-secret-is-re-encrypted-under-the-replica-region-multi-region-key"
GROUP = "cross-service"
SERVICES = ["kms", "secretsmanager"]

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


def _bounded(ctx, budget_s: float) -> float:
    left = ctx.time_left()
    return budget_s if left is None else max(1.0, min(budget_s, left - 20.0))


def _poll(ctx, read, done, what: str):
    """Read until ``done(value)``; raise naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + _bounded(ctx, _SYNC_BUDGET_S)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(2)


def _secret_or_none(sm, secret_id):
    try:
        return sm.describe_secret(SecretId=secret_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_secret(ctx, primary, replica_sm, name, replica_region):
    """Remove the replica, wait until it is gone, then delete the primary and wait for that."""
    if _secret_or_none(primary, name) is None:
        return
    status = _secret_or_none(primary, name).get("ReplicationStatus", [])
    if any(r["Region"] == replica_region for r in status):
        primary.remove_regions_from_replication(SecretId=name, RemoveReplicaRegions=[replica_region])
    _poll(ctx, lambda: _secret_or_none(replica_sm, name), lambda v: v is None, "replica removal")
    primary.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    _poll(ctx, lambda: _secret_or_none(primary, name), lambda v: v is None, "secret deletion")


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A replica made with a replica-Region multi-Region key reports that key as its own.

    The primary keeps its key, and the replica serves its value and follows a later PutSecretValue.
    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/replicate-secrets_troubleshoot.html
    """
    # The replica Region must differ from the run Region; us-east-1 is the default second Region.
    replica_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    kms = ctx.client("kms")
    replica_kms = ctx.client("kms", region=replica_region)
    sm = ctx.client("secretsmanager")
    replica_sm = ctx.client("secretsmanager", region=replica_region)
    name = ctx.unique_name("sim2real-xsvc-mrk")
    tag = [{"TagKey": "sim2real", "TagValue": CHECK}]

    key = kms.create_key(
        Description=f"{name} primary", MultiRegion=True, Tags=tag
    )["KeyMetadata"]
    key_arn = key["Arn"]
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
    assert replica_arn != key_arn and replica_arn.split(":")[3] == replica_region, (
        f"ReplicateKey returned a key outside {replica_region!r}: region {replica_arn.split(':')[3]!r}"
    )
    _poll(
        ctx,
        lambda: replica_kms.describe_key(KeyId=replica_arn)["KeyMetadata"]["KeyState"],
        lambda s: s == "Enabled",
        "the replica key becoming Enabled",
    )

    sm.create_secret(
        Name=name,
        SecretString="first-value",
        KmsKeyId=key_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_secret(ctx, sm, replica_sm, name, replica_region))

    started = sm.replicate_secret_to_regions(
        SecretId=name, AddReplicaRegions=[{"Region": replica_region, "KmsKeyId": replica_arn}]
    )["ReplicationStatus"]
    assert [(r["Region"], r["KmsKeyId"]) for r in started] == [(replica_region, replica_arn)], (
        f"ReplicateSecretToRegions reported {[(r['Region'], r['KmsKeyId'] == replica_arn) for r in started]!r}"
    )

    def _replica_state():
        rows = sm.describe_secret(SecretId=name).get("ReplicationStatus", [])
        state = [r["Status"] for r in rows if r["Region"] == replica_region]
        if state == ["Failed"]:
            raise AssertionError(f"replication to {replica_region} failed: {rows!r}")
        return state

    _poll(ctx, _replica_state, lambda s: s == ["InSync"], "replication reaching InSync")

    primary = sm.describe_secret(SecretId=name)
    assert primary["KmsKeyId"] == key_arn, "the primary no longer reports the primary-Region key"
    replica = replica_sm.describe_secret(SecretId=name)
    assert (replica["KmsKeyId"] == replica_arn, replica.get("PrimaryRegion")) == (True, ctx.region), (
        f"the replica reports its own-Region key: {replica['KmsKeyId'] == replica_arn}, "
        f"primary Region {replica.get('PrimaryRegion')!r}, expected {ctx.region!r}"
    )
    read = replica_sm.get_secret_value(SecretId=name)["SecretString"]
    assert read == "first-value", f"the replica served {read!r}, expected 'first-value'"

    sm.put_secret_value(SecretId=name, SecretString="second-value")
    followed = _poll(
        ctx,
        lambda: replica_sm.get_secret_value(SecretId=name)["SecretString"],
        lambda v: v == "second-value",
        "the replica serving the primary's new value",
    )
    assert followed == "second-value", f"the replica served {followed!r}"
    assert replica_sm.describe_secret(SecretId=name)["KmsKeyId"] == replica_arn, (
        "the replica changed keys after the new version replicated"
    )

    _drop_secret(ctx, sm, replica_sm, name, replica_region)
    assert _secret_or_none(replica_sm, name) is None, "the replica outlived its removal"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
