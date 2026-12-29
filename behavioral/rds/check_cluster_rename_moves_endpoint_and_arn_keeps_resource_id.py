"""cluster-rename-moves-endpoint-and-arn-keeps-resource-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'cluster-rename-moves-endpoint-and-arn-keeps-resource-id'
GROUP = 'cluster-modify'
SERVICES = ['rds']

_TAG = [{"Key": "sim2real", "Value": "cluster-rename"}]


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, reserve: float = 60.0) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(5.0, left - reserve)


def _poll(ctx, read, done, what: str, cap: float = 900.0):
    """Read until ``done(value)``; back off from 2 s to 15 s and raise at the deadline."""
    deadline = time.monotonic() + min(cap, _left(ctx))
    pause, value = 2.0, None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _lookup(rds, ident: str):
    """The cluster named ``ident``, or the (code, message) DescribeDBClusters refuses it with."""
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        raise


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _drop_cluster(ctx, rds, ident: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return
        raise
    _poll(ctx, lambda: _lookup(rds, ident), lambda v: isinstance(v, tuple),
          f"deleted cluster {ident} disappearing")


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming an Aurora cluster keeps its resource id and tags, moves its ARN and endpoints to the
    new name with the same host suffix, and leaves the old identifier unknown to reads and writes.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Modifying.html
    """
    rds = ctx.client("rds")
    net = ctx.network()
    zones = net.availability_zones[:2]
    assert len(zones) == 2, f"the run network spans {len(zones)} zone(s); an Aurora subnet group needs two"

    group = ctx.unique_name("sim2real-ren-sn-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real cluster rename",
        SubnetIds=[net.subnets[z] for z in zones], Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))

    old = ctx.unique_name("sim2real-ren-")
    new = old + "-moved"
    rds.create_db_cluster(
        DBClusterIdentifier=old, Engine="aurora-postgresql", MasterUsername="renadmin",
        MasterUserPassword="Ren-" + ctx.unique_name("p")[-16:], DBSubnetGroupName=group, Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, old))

    first = _poll(ctx, lambda: _lookup(rds, old),
                  lambda v: isinstance(v, dict) and v["Status"] == "available",
                  f"cluster {old} reaching available")
    partition = first["DBClusterArn"].split(":")[1]
    region, account = re.escape(ctx.region), re.escape(ctx.account)
    assert re.fullmatch(rf"arn:{partition}:rds:{region}:{account}:cluster:{re.escape(old)}",
                        first["DBClusterArn"]), f"cluster ARN has the wrong form: {first['DBClusterArn']!r}"
    resource_id = first["DbClusterResourceId"]
    assert re.fullmatch(r"cluster-[A-Z0-9]+", resource_id), f"resource id has the wrong form: {resource_id!r}"
    old_host, old_reader = first["Endpoint"], first["ReaderEndpoint"]
    assert old_host.split(".", 1)[0] == old, f"writer endpoint does not lead with the identifier: {old_host!r}"

    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, new))
    rds.modify_db_cluster(DBClusterIdentifier=old, NewDBClusterIdentifier=new, ApplyImmediately=True)

    moved = _poll(ctx, lambda: _lookup(rds, new),
                  lambda v: isinstance(v, dict) and v["Status"] == "available",
                  f"the cluster answering under {new}")
    assert moved["DBClusterIdentifier"] == new, f"renamed cluster reports {moved['DBClusterIdentifier']!r}"
    assert moved["DbClusterResourceId"] == resource_id, (
        f"the rename changed the resource id to one of form {moved['DbClusterResourceId'][:8]!r}..."
    )
    assert moved["DBClusterArn"] == f"arn:{partition}:rds:{ctx.region}:{ctx.account}:cluster:{new}", (
        f"renamed cluster ARN is {moved['DBClusterArn']!r}"
    )
    for label, before, after in (("writer", old_host, moved["Endpoint"]),
                                 ("reader", old_reader, moved["ReaderEndpoint"])):
        assert after.split(".", 1)[0] == new, f"{label} endpoint after the rename leads with {after.split('.', 1)[0]!r}"
        assert after.split(".", 1)[1] == before.split(".", 1)[1], (
            f"{label} endpoint suffix changed with the rename: {before!r} -> {after!r}"
        )
    assert not moved.get("PendingModifiedValues"), (
        f"an immediate rename left pending values: {moved.get('PendingModifiedValues')!r}"
    )

    _poll(ctx, lambda: rds.list_tags_for_resource(ResourceName=moved["DBClusterArn"])["TagList"],
          lambda t: {"Key": "sim2real", "Value": "cluster-rename"} in t,
          "the renamed cluster's ARN carrying the tag set at create")

    gone = _poll(ctx, lambda: _lookup(rds, old), lambda v: isinstance(v, tuple),
                 f"the old identifier {old} no longer resolving")
    assert gone == ("DBClusterNotFoundFault", f"DBCluster {old} not found."), (
        f"reading the old identifier gave {gone!r}"
    )
    refused = _refusal(lambda: rds.modify_db_cluster(
        DBClusterIdentifier=old, BackupRetentionPeriod=2, ApplyImmediately=True))
    assert refused == ("DBClusterNotFoundFault", "DBCluster not found"), (
        f"modifying through the old identifier gave {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
