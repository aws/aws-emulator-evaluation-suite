"""modify-cluster-port-propagates-to-member-and-new-member-port-is-cluster-scoped."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-cluster-port-propagates-to-member-and-new-member-port-is-cluster-scoped"
GROUP = "cluster-lifecycle"
SERVICES = ["neptune"]

_INITIAL_PORT = 8183
_MODIFIED_PORT = 8184
_REQUESTED_SECOND_MEMBER_PORT = 8190

_PORT_NOT_ON_CLUSTER_MEMBER = (
    "InvalidParameterCombination",
    "The requested DB Instance will be a member of a DB Cluster. "
    "Set database endpoint port number for the DB Cluster.",
)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """ModifyDBCluster(Port, ApplyImmediately=True) is reflected in DescribeDBClusters and in
    the existing member's Endpoint.Port; a second member's own explicit Port is refused, since
    the cluster, not the instance, owns the port.
    """
    neptune = ctx.client("neptune")
    network = ctx.network()

    cluster_id = ctx.unique_name("sim2real-neptune-pp-")
    member_one_id = ctx.unique_name("sim2real-neptune-pp1-")
    member_two_id = ctx.unique_name("sim2real-neptune-pp2-")
    subnet_group_name = ctx.unique_name("sim2real-neptune-pp-sng-")

    neptune.create_db_subnet_group(
        DBSubnetGroupName=subnet_group_name,
        DBSubnetGroupDescription="sim2real neptune modify-port propagation check",
        SubnetIds=network.subnet_ids,
        Tags=[{"Key": "Name", "Value": subnet_group_name}],
    )
    ctx.on_cleanup(lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=subnet_group_name))

    # ----- CreateDBCluster(Port=8183) -----
    created_cluster = neptune.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="neptune",
        Port=_INITIAL_PORT,
        DBSubnetGroupName=subnet_group_name,
        Tags=[{"Key": "Name", "Value": cluster_id}],
    )["DBCluster"]
    ctx.on_cleanup(lambda: _teardown_cluster(neptune, cluster_id))
    assert created_cluster["Port"] == _INITIAL_PORT, created_cluster

    cluster = _await_cluster_status(neptune, cluster_id, "available")
    assert cluster["Port"] == _INITIAL_PORT, cluster

    # ----- CreateDBInstance, the cluster's one member, with no Port of its own -----
    created_member_one = neptune.create_db_instance(
        DBInstanceIdentifier=member_one_id,
        DBClusterIdentifier=cluster_id,
        DBInstanceClass="db.t3.medium",
        Engine="neptune",
        PubliclyAccessible=False,
        Tags=[{"Key": "Name", "Value": member_one_id}],
    )["DBInstance"]
    ctx.on_cleanup(lambda: _teardown_instance(neptune, member_one_id))
    assert created_member_one["DBInstanceIdentifier"] == member_one_id, created_member_one

    member_one = _await_instance_status(neptune, member_one_id, "available")
    assert member_one["Endpoint"]["Port"] == _INITIAL_PORT, member_one["Endpoint"]

    # ----- ModifyDBCluster(Port=8184, ApplyImmediately=True) -----
    neptune.modify_db_cluster(
        DBClusterIdentifier=cluster_id,
        Port=_MODIFIED_PORT,
        ApplyImmediately=True,
    )
    cluster = _await_cluster_status(neptune, cluster_id, "available")
    assert cluster["Port"] == _MODIFIED_PORT, cluster

    # ----- DescribeDBClusters, a separate read, confirms the new port -----
    described_cluster = neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    assert described_cluster["Port"] == _MODIFIED_PORT, described_cluster

    # ----- the existing member's own endpoint converges on the new port -----
    member_one = _await_instance_port(neptune, member_one_id, _MODIFIED_PORT)
    assert member_one["Endpoint"]["Port"] == _MODIFIED_PORT, member_one["Endpoint"]

    described_member_one = neptune.describe_db_instances(
        DBInstanceIdentifier=member_one_id
    )["DBInstances"][0]
    assert described_member_one["Endpoint"]["Port"] == _MODIFIED_PORT, described_member_one["Endpoint"]

    # ----- a second member's own explicit Port is refused: the cluster owns the port -----
    # Registered first, so an unexpected success cannot leak an instance that blocks the cluster.
    ctx.on_cleanup(lambda: _teardown_instance(neptune, member_two_id))
    try:
        second_member_result = neptune.create_db_instance(
            DBInstanceIdentifier=member_two_id,
            DBClusterIdentifier=cluster_id,
            DBInstanceClass="db.t3.medium",
            Engine="neptune",
            PubliclyAccessible=False,
            Port=_REQUESTED_SECOND_MEMBER_PORT,
            Tags=[{"Key": "Name", "Value": member_two_id}],
        )
    except ClientError as exc:
        err = exc.response["Error"]
        assert err["Code"] == _PORT_NOT_ON_CLUSTER_MEMBER[0], (
            f"expected code {_PORT_NOT_ON_CLUSTER_MEMBER[0]!r}, got {err['Code']!r}: "
            f"{err.get('Message')!r}"
        )
        assert err["Message"] == _PORT_NOT_ON_CLUSTER_MEMBER[1], (
            f"expected message {_PORT_NOT_ON_CLUSTER_MEMBER[1]!r}, got {err['Message']!r}"
        )
    else:
        raise AssertionError(
            f"expected CreateDBInstance with its own Port on a cluster member to be refused, "
            f"but it succeeded: {second_member_result!r}"
        )

    # ----- the refused second member was never created -----
    rejected_code = None
    try:
        neptune.describe_db_instances(DBInstanceIdentifier=member_two_id)
    except ClientError as exc:
        rejected_code = exc.response["Error"]["Code"]
    assert rejected_code == "DBInstanceNotFound", (
        f"the refused create must not have left an instance behind; describe returned "
        f"code={rejected_code!r}"
    )


# ===== helpers =====
def _await_cluster_status(neptune, cluster_id, want_status, timeout_s=600):
    deadline = time.monotonic() + timeout_s
    desc = None
    while time.monotonic() < deadline:
        desc = neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        if desc["Status"] == want_status:
            return desc
        time.sleep(5)
    raise AssertionError(
        f"cluster {cluster_id!r} never reached {want_status!r} within {timeout_s}s "
        f"(last status={desc['Status'] if desc else None!r})"
    )


def _await_instance_status(neptune, instance_id, want_status, timeout_s=900):
    deadline = time.monotonic() + timeout_s
    desc = None
    while time.monotonic() < deadline:
        desc = neptune.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
        if desc["DBInstanceStatus"] == want_status:
            return desc
        time.sleep(5)
    raise AssertionError(
        f"instance {instance_id!r} never reached {want_status!r} within {timeout_s}s "
        f"(last status={desc['DBInstanceStatus'] if desc else None!r})"
    )


def _await_instance_port(neptune, instance_id, want_port, timeout_s=600):
    """Poll until the instance's own status is available with the exact asserted port."""
    deadline = time.monotonic() + timeout_s
    desc = None
    while time.monotonic() < deadline:
        desc = neptune.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
        if desc["DBInstanceStatus"] == "available" and desc["Endpoint"]["Port"] == want_port:
            return desc
        time.sleep(5)
    raise AssertionError(
        f"instance {instance_id!r} endpoint port never became {want_port!r} within {timeout_s}s "
        f"(last status={desc['DBInstanceStatus'] if desc else None!r}, "
        f"last port={desc['Endpoint']['Port'] if desc else None!r})"
    )


def _teardown_instance(neptune, instance_id, timeout_s=900):
    """Deletes the instance and waits until it is gone, so a dependent subnet group can delete."""
    try:
        neptune.delete_db_instance(DBInstanceIdentifier=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            neptune.describe_db_instances(DBInstanceIdentifier=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                return
            raise
        time.sleep(5)
    raise AssertionError(f"instance {instance_id!r} never disappeared within {timeout_s}s")


def _teardown_cluster(neptune, cluster_id, timeout_s=600):
    """Deletes the cluster and waits until it is gone, so a dependent subnet group can delete."""
    try:
        neptune.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        time.sleep(5)
    raise AssertionError(f"cluster {cluster_id!r} never disappeared within {timeout_s}s")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
