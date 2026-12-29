"""redis-replication-group-without-at-rest-flag-stays-unencrypted-at-rest."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redis-replication-group-without-at-rest-flag-stays-unencrypted-at-rest"
GROUP = "encryption-at-rest"
SERVICES = ["elasticache"]

NODE_TYPE = "cache.t4g.micro"
SETTLE_S = 1500.0


def _bounded(ctx, want: float) -> float:
    """``want`` seconds, cut to what the runner has left minus a margin for teardown."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 90.0))


def _rg(ec, rg_id: str) -> dict | None:
    try:
        return ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise


def _until_available(ctx, ec, rg_ids: list[str]) -> dict[str, dict]:
    """Poll each group until it reads available; a create-failed or vanished group raises."""
    deadline = time.monotonic() + _bounded(ctx, SETTLE_S)
    pause = 2.0
    ready: dict[str, dict] = {}
    while True:
        for rg_id in rg_ids:
            if rg_id in ready:
                continue
            seen = _rg(ec, rg_id)
            status = None if seen is None else seen["Status"]
            if status == "available":
                ready[rg_id] = seen
            elif status in (None, "create-failed"):
                raise AssertionError(f"replication group {rg_id} read {status!r} while creating")
        if len(ready) == len(rg_ids):
            return ready
        if time.monotonic() > deadline:
            raise AssertionError(f"groups not available in time; ready: {sorted(ready)!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _until_gone(ctx, ec, rg_ids: list[str]) -> None:
    deadline = time.monotonic() + _bounded(ctx, SETTLE_S)
    pause = 2.0
    while True:
        left = [r for r in rg_ids if _rg(ec, r) is not None]
        if not left:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"replication groups still listed after delete: {left!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _discard_rg(ctx, ec, rg_id: str) -> None:
    """Delete the group once it can be deleted, then wait until a read finds it gone."""
    deadline = time.monotonic() + _bounded(ctx, SETTLE_S)
    pause = 2.0
    requested = False
    while True:
        seen = _rg(ec, rg_id)
        if seen is None:
            return
        if not requested and seen["Status"] in ("available", "create-failed"):
            try:
                ec.delete_replication_group(ReplicationGroupId=rg_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ReplicationGroupNotFoundFault":
                    raise
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"replication group {rg_id} still reads {seen['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _discard_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


def _not_found(fn) -> tuple[str, str]:
    """The (code, message) a read is refused with; a read that answers raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the read to be refused, it answered {answer!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Redis OSS replication group created without AtRestEncryptionEnabled is not encrypted at
    rest, on the group and on its node; only the twin that sends the flag as true is encrypted.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_CreateReplicationGroup.html
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    label = [{"Key": "sim2real", "Value": CHECK}]

    subnets = ctx.unique_name("sim2real-ecatr-sn-").lower()
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnets,
        CacheSubnetGroupDescription="sim2real at-rest default subnets",
        SubnetIds=net.subnet_ids[:2],
        Tags=label,
    )
    ctx.on_cleanup(lambda n=subnets: _discard_subnet_group(ec, n))

    common = dict(
        Engine="redis",
        CacheNodeType=NODE_TYPE,
        NumCacheClusters=1,
        CacheSubnetGroupName=subnets,
        SecurityGroupIds=[net.security_group_id],
        Tags=label,
    )
    plain_id = ctx.unique_name("sim2real-ecatr-p-").lower()
    plain = ec.create_replication_group(
        ReplicationGroupId=plain_id,
        ReplicationGroupDescription="sim2real redis without the at-rest flag",
        **common,
    )["ReplicationGroup"]
    ctx.on_cleanup(lambda r=plain_id: _discard_rg(ctx, ec, r))

    sealed_id = ctx.unique_name("sim2real-ecatr-s-").lower()
    sealed = ec.create_replication_group(
        ReplicationGroupId=sealed_id,
        ReplicationGroupDescription="sim2real redis with the at-rest flag",
        AtRestEncryptionEnabled=True,
        **common,
    )["ReplicationGroup"]
    ctx.on_cleanup(lambda r=sealed_id: _discard_rg(ctx, ec, r))

    created = (plain.get("AtRestEncryptionEnabled"), sealed.get("AtRestEncryptionEnabled"))
    assert created == (False, True), (
        f"create answered AtRestEncryptionEnabled (without flag, with flag) = {created!r}"
    )

    ready = _until_available(ctx, ec, [plain_id, sealed_id])
    for rg_id, want in ((plain_id, False), (sealed_id, True)):
        group = ready[rg_id]
        assert group["Engine"] == "redis", f"{rg_id} reads engine {group.get('Engine')!r}"
        assert group.get("AtRestEncryptionEnabled") is want, (
            f"{rg_id} reads AtRestEncryptionEnabled {group.get('AtRestEncryptionEnabled')!r}, "
            f"expected {want!r}"
        )
        members = group["MemberClusters"]
        assert len(members) == 1, f"{rg_id} lists members {members!r}, one was requested"
        node = ec.describe_cache_clusters(CacheClusterId=members[0])["CacheClusters"][0]
        assert (node["ReplicationGroupId"], node.get("AtRestEncryptionEnabled")) == (rg_id, want), (
            f"member of {rg_id} reads group and AtRestEncryptionEnabled "
            f"{(node.get('ReplicationGroupId'), node.get('AtRestEncryptionEnabled'))!r}"
        )

    for rg_id in (plain_id, sealed_id):
        ec.delete_replication_group(ReplicationGroupId=rg_id)
    _until_gone(ctx, ec, [plain_id, sealed_id])
    gone = _not_found(lambda: ec.describe_replication_groups(ReplicationGroupId=plain_id))
    assert gone == ("ReplicationGroupNotFoundFault", f"ReplicationGroup {plain_id} not found."), (
        f"the deleted group read back as {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
