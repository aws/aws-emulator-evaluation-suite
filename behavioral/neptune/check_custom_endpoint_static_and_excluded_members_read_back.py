"""custom-endpoint-static-and-excluded-members-read-back."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-endpoint-static-and-excluded-members-read-back"
GROUP = "cluster-endpoints"
SERVICES = ["neptune"]

_CLASS = "db.t3.medium"


def _left(ctx, fallback: float = 1700.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _drop_subnet_group(neptune, name: str, ctx) -> None:
    """Delete the subnet group, waiting while a cluster that is still deleting holds it."""
    deadline = time.monotonic() + max(30.0, min(900.0, _left(ctx) - 30))
    delay = 2.0
    while True:
        try:
            neptune.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _drop_cluster(neptune, cluster_id: str, ctx) -> None:
    """Delete the cluster without a final snapshot and wait until a describe no longer finds it."""
    deadline = time.monotonic() + max(60.0, min(1200.0, _left(ctx) - 60))
    delay = 2.0
    while True:
        try:
            neptune.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    while True:
        try:
            neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {cluster_id!r} was still present when cleanup ran out")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _drop_instance(neptune, instance_id: str, ctx) -> None:
    """Delete the instance and wait until it is gone, so the cluster delete after it can proceed."""
    deadline = time.monotonic() + max(60.0, min(1500.0, _left(ctx) - 60))
    delay = 2.0
    while True:
        try:
            neptune.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    while True:
        try:
            neptune.describe_db_instances(DBInstanceIdentifier=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance {instance_id!r} was still present when cleanup ran out")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _endpoint(neptune, cluster_id: str, endpoint_id: str) -> list[dict]:
    return neptune.describe_db_cluster_endpoints(
        DBClusterIdentifier=cluster_id, DBClusterEndpointIdentifier=endpoint_id
    )["DBClusterEndpoints"]


def _drop_endpoint(neptune, cluster_id: str, endpoint_id: str, ctx) -> None:
    """Delete a custom endpoint, waiting while it is still being created, then until it is gone."""
    deadline = time.monotonic() + max(60.0, min(600.0, _left(ctx) - 60))
    delay = 2.0
    while True:
        try:
            neptune.delete_db_cluster_endpoint(DBClusterEndpointIdentifier=endpoint_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterEndpointNotFoundFault":
                return
            if code != "InvalidDBClusterEndpointStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    while True:
        if not _endpoint(neptune, cluster_id, endpoint_id):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint {endpoint_id!r} still listed when cleanup ran out")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _until(read, done, what: str, ctx, reserve: float):
    deadline = time.monotonic() + max(60.0, min(1500.0, _left(ctx) - reserve))
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A custom endpoint created with a static list and one created with an exclusion list each read
    back from DescribeDBClusterEndpoints with the type and members they were given, ids lowercased.
    """
    neptune = ctx.client("neptune")
    net = ctx.network()

    group = ctx.unique_name("sim2real-np-ce-sng-").lower()
    neptune.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real custom endpoint subnets",
        SubnetIds=net.subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _drop_subnet_group(neptune, g, ctx))

    cluster_id = ctx.unique_name("sim2real-np-ce-").lower()
    neptune.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="neptune",
        DBSubnetGroupName=group,
        DeletionProtection=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda c=cluster_id: _drop_cluster(neptune, c, ctx))
    _until(
        lambda: neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0],
        lambda c: c["Status"] == "available",
        "cluster status",
        ctx,
        1300,
    )

    instance_id = f"{cluster_id}-i1"
    neptune.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBInstanceClass=_CLASS,
        Engine="neptune",
        DBClusterIdentifier=cluster_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda i=instance_id: _drop_instance(neptune, i, ctx))
    _until(
        lambda: neptune.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0][
            "DBInstanceStatus"
        ],
        lambda s: s == "available",
        "instance status",
        ctx,
        900,
    )

    tag = [{"Key": "sim2real", "Value": CHECK}]
    sent_static = ctx.unique_name("Sim2Real-Static-")
    sent_excluded = ctx.unique_name("Sim2Real-Excl-")
    wanted = {
        sent_static.lower(): {
            "EndpointType": "ANY", "StaticMembers": [instance_id], "ExcludedMembers": []},
        sent_excluded.lower(): {
            "EndpointType": "READER", "StaticMembers": [], "ExcludedMembers": [instance_id]},
    }
    for sent in (sent_static, sent_excluded):
        spec = wanted[sent.lower()]
        members = (
            {"StaticMembers": spec["StaticMembers"]}
            if spec["StaticMembers"]
            else {"ExcludedMembers": spec["ExcludedMembers"]}
        )
        neptune.create_db_cluster_endpoint(
            DBClusterIdentifier=cluster_id,
            DBClusterEndpointIdentifier=sent,
            EndpointType=spec["EndpointType"],
            Tags=tag,
            **members,
        )
        ctx.on_cleanup(lambda e=sent.lower(): _drop_endpoint(neptune, cluster_id, e, ctx))

    for endpoint_id, spec in wanted.items():
        found = _until(
            lambda e=endpoint_id: _endpoint(neptune, cluster_id, e),
            lambda rows: len(rows) == 1 and rows[0]["Status"] == "available",
            f"endpoint {endpoint_id}",
            ctx,
            700,
        )[0]
        read = {
            "DBClusterEndpointIdentifier": found["DBClusterEndpointIdentifier"],
            "DBClusterIdentifier": found["DBClusterIdentifier"],
            "EndpointType": found["EndpointType"],
            "CustomEndpointType": found.get("CustomEndpointType"),
            "StaticMembers": found.get("StaticMembers", []),
            "ExcludedMembers": found.get("ExcludedMembers", []),
        }
        expect = {
            "DBClusterEndpointIdentifier": endpoint_id,
            "DBClusterIdentifier": cluster_id,
            "EndpointType": "CUSTOM",
            "CustomEndpointType": spec["EndpointType"],
            "StaticMembers": spec["StaticMembers"],
            "ExcludedMembers": spec["ExcludedMembers"],
        }
        assert read == expect, f"endpoint {endpoint_id!r} read back {read!r}, expected {expect!r}"
        arn = found["DBClusterEndpointArn"]
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:cluster-endpoint:{re.escape(endpoint_id)}",
            arn,
        ), f"endpoint ARN {arn!r} does not name {endpoint_id!r} in this account and region"

    listed = neptune.describe_db_cluster_endpoints(DBClusterIdentifier=cluster_id)[
        "DBClusterEndpoints"
    ]
    custom = sorted(e["DBClusterEndpointIdentifier"] for e in listed if e["EndpointType"] == "CUSTOM")
    assert custom == sorted(wanted), f"the cluster lists custom endpoints {custom!r}"
    builtin = sorted(e["EndpointType"] for e in listed if e["EndpointType"] != "CUSTOM")
    assert builtin == ["READER", "WRITER"], f"the cluster lists built-in endpoints {builtin!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
