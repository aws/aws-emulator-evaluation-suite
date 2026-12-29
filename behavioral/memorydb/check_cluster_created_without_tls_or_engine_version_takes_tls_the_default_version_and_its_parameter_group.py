"""cluster-created-without-tls-or-engine-version-takes-tls-the-default-version-and-its-parameter-group."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-created-without-tls-or-engine-version-takes-tls-the-default-version-and-its-parameter-group"
GROUP = "clusters"
SERVICES = ["memorydb"]

_NODE_TYPE = "db.t4g.small"
_ENGINE = "redis"


def _cluster(mdb, name: str):
    try:
        found = mdb.describe_clusters(ClusterName=name)["Clusters"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
            return None
        raise
    return found[0] if found else None


def _wait(read, settled, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _retire_cluster(ctx, mdb, name: str) -> None:
    budget = max(60.0, ctx.time_left() or 1800.0)
    deadline = time.monotonic() + budget
    while True:
        try:
            mdb.delete_cluster(ClusterName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundFault":
                return
            current = _cluster(mdb, name)
            if current is None or current["Status"] == "deleting":
                break
            if code != "InvalidClusterStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    _wait(lambda: _cluster(mdb, name), lambda c: c is None,
          max(30.0, deadline - time.monotonic()), f"cluster {name} was not deleted")


def _retire_subnet_group(mdb, name: str) -> None:
    try:
        mdb.delete_subnet_group(SubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "SubnetGroupNotFoundFault":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Redis OSS cluster created without TLSEnabled or EngineVersion comes up with TLS on, the
    version DescribeEngineVersions marks default and that version's default parameter group."""
    mdb = ctx.client("memorydb")
    net = ctx.network()
    name = ctx.unique_name("sim2real-mdbdef-").lower()
    labels = [{"Key": "sim2real", "Value": CHECK}]

    mdb.create_subnet_group(
        SubnetGroupName=name,
        Description="sim2real memorydb cluster defaults",
        SubnetIds=net.subnet_ids,
        Tags=labels,
    )
    ctx.on_cleanup(lambda n=name: _retire_subnet_group(mdb, n))

    ctx.on_cleanup(lambda n=name: _retire_cluster(ctx, mdb, n))
    created = mdb.create_cluster(
        ClusterName=name,
        NodeType=_NODE_TYPE,
        Engine=_ENGINE,
        NumShards=1,
        NumReplicasPerShard=0,
        ACLName="open-access",
        SubnetGroupName=name,
        SecurityGroupIds=[net.security_group_id],
        SnapshotRetentionLimit=0,
        Tags=labels,
    )["Cluster"]
    assert re.fullmatch(
        rf"arn:[^:]+:memorydb:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}",
        created["ARN"],
    ), f"CreateCluster returned an ARN of shape {created['ARN']!r}"

    left = ctx.time_left()
    wait_s = 1500.0 if left is None else max(60.0, min(1500.0, left - 300.0))
    cluster = _wait(lambda: _cluster(mdb, name),
                    lambda c: c is not None and c["Status"] != "creating",
                    wait_s, f"cluster {name} did not leave creating")
    assert cluster["Status"] == "available", (
        f"cluster {name} settled as {cluster['Status']!r}, not available"
    )

    defaults = mdb.describe_engine_versions(Engine=_ENGINE, DefaultOnly=True)["EngineVersions"]
    assert len(defaults) == 1, (
        f"DescribeEngineVersions named {len(defaults)} default {_ENGINE} versions: {defaults!r}"
    )
    default = defaults[0]

    assert cluster["TLSEnabled"] is True, (
        f"a cluster created without TLSEnabled reports TLSEnabled={cluster['TLSEnabled']!r}"
    )
    assert cluster["Engine"] == _ENGINE, f"the cluster reports engine {cluster['Engine']!r}"
    assert cluster["EngineVersion"] == default["EngineVersion"], (
        f"the cluster runs {cluster['EngineVersion']!r}, the default {_ENGINE} version is "
        f"{default['EngineVersion']!r}"
    )
    expected_group = "default." + default["ParameterGroupFamily"].replace("_", "-")
    assert cluster["ParameterGroupName"] == expected_group, (
        f"the cluster uses parameter group {cluster['ParameterGroupName']!r}, not {expected_group!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
