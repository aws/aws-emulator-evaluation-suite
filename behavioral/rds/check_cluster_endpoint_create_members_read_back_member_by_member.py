"""cluster-endpoint-create-members-read-back-member-by-member."""
from __future__ import annotations

import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-endpoint-create-members-read-back-member-by-member"
GROUP = "cluster-endpoint"
SERVICES = ["rds"]

_ENGINE = "aurora-mysql"
_CLASS = "db.t4g.medium"
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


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


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    usable = cap_s if left is None else min(cap_s, left - 30)
    return time.monotonic() + max(usable, 0)


def _poll(ctx, read, done, what: str, cap_s: float = 1500.0):
    """Read until ``done(value)``, bounded by the check's remaining time; raises on timeout."""
    end = _deadline(ctx, cap_s)
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{what}: condition not met in time, last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)  # backs off: provisioning takes minutes


def _gone(read, code: str):
    def probe():
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return True
            raise
        return False

    return probe


def _instance_status(rds, instance_id: str) -> str:
    return rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0][
        "DBInstanceStatus"
    ]


def _delete_endpoint(ctx, rds, endpoint_id: str) -> None:
    try:
        rds.delete_db_cluster_endpoint(DBClusterEndpointIdentifier=endpoint_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterEndpointNotFoundFault":
            raise
    _poll(
        ctx,
        lambda: rds.describe_db_cluster_endpoints(DBClusterEndpointIdentifier=endpoint_id)[
            "DBClusterEndpoints"
        ],
        lambda eps: eps == [],
        f"endpoint {endpoint_id} deletion",
        cap_s=600,
    )


def _delete_cluster(ctx, rds, cluster_id: str) -> None:
    """Wait until the cluster has no instances left, then delete it and wait until it is gone."""
    try:
        _poll(
            ctx,
            lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0][
                "DBClusterMembers"
            ],
            lambda members: members == [],
            f"instances of {cluster_id} deletion",
        )
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    probe = _gone(lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id),
                  "DBClusterNotFoundFault")
    _poll(ctx, probe, bool, f"cluster {cluster_id} deletion")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A custom cluster endpoint reads back through DescribeDBClusterEndpoints with every member its
    create set: identifier, cluster, custom type, and the static or the excluded member list.
    """
    rds = ctx.client("rds")
    net = ctx.network()
    cluster_id = ctx.unique_name("sim2real-cep-").lower()
    region, account = re.escape(ctx.region), ctx.account

    subnet_group = ctx.unique_name("sim2real-cep-sng-").lower()
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="custom endpoint members",
        SubnetIds=list(net.subnet_ids), Tags=_TAGS,
    )
    ctx.on_cleanup(_teardown(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
        "DBSubnetGroupNotFoundFault",
    ))

    db_user = "dbadmin"
    db_password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))
    created = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine=_ENGINE, MasterUsername=db_user,
        MasterUserPassword=db_password, DBSubnetGroupName=subnet_group,
        BackupRetentionPeriod=1, DeletionProtection=False, Tags=_TAGS,
    )["DBCluster"]
    ctx.on_cleanup(lambda: _delete_cluster(ctx, rds, cluster_id))
    assert re.match(rf"^arn:aws[a-z-]*:rds:{region}:{account}:cluster:{cluster_id}$",
                    created["DBClusterArn"]), "cluster ARN has an unexpected shape"

    instance_ids = []
    for role in ("wr", "rd"):
        instance_id = ctx.unique_name(f"sim2real-cep-{role}-").lower()
        made = rds.create_db_instance(
            DBInstanceIdentifier=instance_id, DBClusterIdentifier=cluster_id, Engine=_ENGINE,
            DBInstanceClass=_CLASS, PubliclyAccessible=False, Tags=_TAGS,
        )["DBInstance"]
        ctx.on_cleanup(_teardown(
            lambda i=instance_id: rds.delete_db_instance(DBInstanceIdentifier=i),
            "DBInstanceNotFound",
        ))
        assert re.match(rf"^arn:aws[a-z-]*:rds:{region}:{account}:db:{instance_id}$",
                        made["DBInstanceArn"]), "instance ARN has an unexpected shape"
        instance_ids.append(instance_id)

    for instance_id in instance_ids:
        _poll(ctx, lambda i=instance_id: _instance_status(rds, i),
              lambda s: s == "available", f"instance {instance_id} available")
    members = _poll(
        ctx,
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0],
        lambda c: c["Status"] == "available" and len(c["DBClusterMembers"]) == 2,
        f"cluster {cluster_id} available with both instances",
    )["DBClusterMembers"]
    member_ids = {m["DBInstanceIdentifier"] for m in members}
    assert member_ids == set(instance_ids), (
        f"cluster members were {sorted(member_ids)!r}, expected the created {sorted(instance_ids)!r}"
    )
    writer = [m["DBInstanceIdentifier"] for m in members if m["IsClusterWriter"]]
    assert len(writer) == 1, f"cluster members were {members!r}, expected one writer"
    writer_id = writer[0]
    assert writer_id in instance_ids, f"writer {writer_id!r} is not one of {instance_ids!r}"
    reader_id = next(i for i in instance_ids if i != writer_id)

    asked = {
        ctx.unique_name("sim2real-cep-st-").lower(): {
            "EndpointType": "READER", "StaticMembers": [reader_id], "ExcludedMembers": [],
        },
        ctx.unique_name("sim2real-cep-ex-").lower(): {
            "EndpointType": "ANY", "StaticMembers": [], "ExcludedMembers": [writer_id],
        },
    }
    for endpoint_id, spec in asked.items():
        kwargs = {k: v for k, v in spec.items() if v}
        resp = rds.create_db_cluster_endpoint(
            DBClusterIdentifier=cluster_id, DBClusterEndpointIdentifier=endpoint_id, Tags=_TAGS,
            **kwargs,
        )
        ctx.on_cleanup(lambda e=endpoint_id: _delete_endpoint(ctx, rds, e))
        assert re.match(
            rf"^arn:aws[a-z-]*:rds:{region}:{account}:cluster-endpoint:{endpoint_id}$",
            resp["DBClusterEndpointArn"],
        ), f"endpoint ARN for {endpoint_id!r} has an unexpected shape"

    for endpoint_id, spec in asked.items():
        got = _poll(
            ctx,
            lambda e=endpoint_id: rds.describe_db_cluster_endpoints(
                DBClusterEndpointIdentifier=e)["DBClusterEndpoints"],
            lambda eps: len(eps) == 1 and eps[0]["Status"] == "available",
            f"endpoint {endpoint_id} available",
            cap_s=600,
        )[0]
        read = {
            "DBClusterEndpointIdentifier": got["DBClusterEndpointIdentifier"],
            "DBClusterIdentifier": got["DBClusterIdentifier"],
            "EndpointType": got["EndpointType"],
            "CustomEndpointType": got["CustomEndpointType"],
            "StaticMembers": got["StaticMembers"],
            "ExcludedMembers": got["ExcludedMembers"],
        }
        want = {
            "DBClusterEndpointIdentifier": endpoint_id,
            "DBClusterIdentifier": cluster_id,
            "EndpointType": "CUSTOM",
            "CustomEndpointType": spec["EndpointType"],
            "StaticMembers": spec["StaticMembers"],
            "ExcludedMembers": spec["ExcludedMembers"],
        }
        assert read == want, f"endpoint {endpoint_id!r} read back {read!r}, expected {want!r}"

    custom = set()
    for page in rds.get_paginator("describe_db_cluster_endpoints").paginate(
        DBClusterIdentifier=cluster_id
    ):
        for ep in page["DBClusterEndpoints"]:
            if ep["EndpointType"] == "CUSTOM":
                custom.add(ep["DBClusterEndpointIdentifier"])
    assert custom == set(asked), (
        f"listing the cluster's endpoints gave custom endpoints {sorted(custom)!r}, "
        f"expected {sorted(asked)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
