"""create-cluster-kms-key-kms-cannot-resolve-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-kms-key-kms-cannot-resolve-rejected"
GROUP = "clusters"
SERVICES = ["kms", "memorydb"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _gone_ok(undo, *missing: str):
    """A teardown that treats only the resource's own not-found codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; a key already pending deletion counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _until(ctx, what: str, probe, cap_s: float = 120.0):
    """Poll ``probe()`` until truthy and return it; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {cap:.0f}s")
        time.sleep(2)


def _drop_cluster(ctx, mdb, cluster: str) -> None:
    """Delete a cluster an accepted request would have made, then wait until it is gone."""
    try:
        mdb.delete_cluster(ClusterName=cluster)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
            return
        raise
    left = ctx.time_left()
    deadline = time.monotonic() + (1500.0 if left is None else max(60.0, left - 30.0))
    while True:
        try:
            mdb.describe_clusters(ClusterName=cluster)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {cluster} was still listed when cleanup ran out of time")
        time.sleep(2)


def _alias_resolves(kms, alias: str) -> bool:
    try:
        kms.describe_key(KeyId=alias)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return False
        raise
    return True


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster resolves KmsKeyId through KMS before anything else: a key ARN or an alias KMS
    does not know is refused with InvalidParameterValueException, and an alias that resolves to a
    customer managed key passes on to the next rule.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/at-rest-encryption.html
    """
    kms = ctx.client("kms")
    mdb = ctx.client("memorydb")
    name = ctx.unique_name("sim2real-xsvc-mdbkms-").lower()

    key = kms.create_key(
        Description="sim2real memorydb key resolution",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        key["KeyId"]), f"CreateKey returned key id {key['KeyId']!r}"
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                        rf"{re.escape(key['KeyId'])}", key["Arn"]), \
        f"CreateKey returned key ARN {key['Arn']!r}"
    alias = f"alias/{name}"
    kms.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    ctx.on_cleanup(_gone_ok(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    cluster = f"{name}-c"
    # Neither the subnet group nor the ACL exists, so no request below can create a cluster.
    group = f"{name}-sg"
    ctx.on_cleanup(lambda: _drop_cluster(ctx, mdb, cluster))

    def create(key_id: str):
        return mdb.create_cluster(
            ClusterName=cluster, NodeType="db.t4g.small", NumShards=1, NumReplicasPerShard=0,
            ACLName=f"{name}-acl", SubnetGroupName=group, SnapshotRetentionLimit=0,
            KmsKeyId=key_id, Tags=_LABEL,
        )

    def unknown(key_id: str) -> tuple[str, str]:
        return "InvalidParameterValueException", f"KMS key does not exist with key id: {key_id}"

    group_missing = ("InvalidParameterCombinationException", "Subnet Group not found.")
    for form in (key["Arn"], alias):
        got = _refused(lambda k=form: create(k))
        kind = "ARN" if form.startswith("arn:") else "alias"
        assert got == group_missing, f"the key's {kind}, which KMS resolves, was answered {got!r}"

    # A well-formed key ARN in this account and Region that KMS has never issued.
    ghost = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"
    got = _refused(lambda: create(ghost))
    assert got == unknown(ghost), f"an unknown key ARN was answered {got!r}"

    # Break only the alias: KMS no longer resolves it and MemoryDB refuses it.
    kms.delete_alias(AliasName=alias)
    _until(ctx, "the alias deletion", lambda: not _alias_resolves(kms, alias))
    # MemoryDB may resolve aliases through a cache, so the refusal is awaited, then asserted.
    seen: list = []
    _until(ctx, "the deleted alias being refused", lambda: seen.append(
        _refused(lambda: create(alias))) or seen[-1] == unknown(alias), 40.0)
    assert seen[-1] == unknown(alias), f"a deleted alias was answered {seen[-1]!r}"
    absent = _refused(lambda: mdb.describe_clusters(ClusterName=cluster))
    assert absent == ("ClusterNotFoundFault", f"Cluster {cluster} not found."), (
        f"after the refusals DescribeClusters answered {absent!r}"
    )

    # Restore the alias: the identical request passes key resolution again.
    kms.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    _until(ctx, "the alias re-creation", lambda: _alias_resolves(kms, alias))
    seen.clear()
    _until(ctx, "the restored alias resolving", lambda: seen.append(
        _refused(lambda: create(alias))) or seen[-1] != unknown(alias), 40.0)
    assert seen[-1] == group_missing, f"the restored alias was answered {seen[-1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
