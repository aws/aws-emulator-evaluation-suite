"""modify-cluster-port-outside-1150-to-65535-rejected."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-cluster-port-outside-1150-to-65535-rejected"
GROUP = "cluster_lifecycle"
SERVICES = ["rds"]

_START_PORT = 5432
_TAGS = [{"Key": "sim2real", "Value": "cluster-port-range"}]


def _cluster(rds, ident):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _settled(ctx, rds, ident, accept, what):
    """Poll the cluster until ``accept``, backing off from 2 s; raise with its last state."""
    left = ctx.time_left()
    left = 1700.0 if left is None else left
    end = time.monotonic() + max(30.0, min(1200.0, left - 300.0))
    pause = 2.0
    while True:
        got = _cluster(rds, ident)
        if got is not None and accept(got):
            return got
        if time.monotonic() > end:
            last = None if got is None else (got["Status"], got["Port"])
            raise AssertionError(f"cluster never reached {what}; last (status, port) {last!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _drop_cluster(rds, ident):
    pause = 2.0
    for _ in range(10):
        try:
            rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault":
                raise
            got = _cluster(rds, ident)
            if got is not None and got["Status"] == "deleting":
                break
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    end = time.monotonic() + 1200
    pause = 2.0
    while _cluster(rds, ident) is not None:
        if time.monotonic() > end:
            raise RuntimeError(f"cluster {ident} still present after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _drop_subnet_group(rds, name):
    pause = 2.0
    for _ in range(10):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    rds.delete_db_subnet_group(DBSubnetGroupName=name)


def _drop_group(ec2, group_id):
    pause = 2.0
    for _ in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    ec2.delete_security_group(GroupId=group_id)


def _refusal(call):
    """(code, message) of the refusal ``call`` returns; raises if it is accepted."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the out-of-range port was accepted")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBCluster refuses Port 1149 and 65536 and keeps the cluster's port; the bounds 1150
    and 65535 themselves are accepted and read back.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBCluster.html
    """
    rds = ctx.client("rds")
    versions = rds.describe_db_engine_versions(
        Engine="aurora-postgresql", DefaultOnly=True
    )["DBEngineVersions"]
    assert versions, "no default aurora-postgresql engine version in this region"

    ec2 = ctx.client("ec2")
    net = ctx.network()
    # The cluster's own group, with no ingress: nothing connects to it.
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-portrange-sg-"),
        Description="sim2real cluster port range", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _drop_group(ec2, g))

    subnets = ctx.unique_name("sim2real-portrange-sn-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real cluster port range",
        SubnetIds=net.subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda n=subnets: _drop_subnet_group(rds, n))

    ident = ctx.unique_name("sim2real-portrange-cl-")
    rds.create_db_cluster(
        DBClusterIdentifier=ident, Engine="aurora-postgresql",
        EngineVersion=versions[0]["EngineVersion"], MasterUsername="rangeowner",
        MasterUserPassword="Pw" + secrets.token_hex(16), Port=_START_PORT,
        DBSubnetGroupName=subnets, VpcSecurityGroupIds=[sg], BackupRetentionPeriod=1,
        DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda c=ident: _drop_cluster(rds, c))
    _settled(ctx, rds, ident, lambda c: c["Status"] == "available", "available")

    for bad in (1149, 65536):
        got = _refusal(lambda p=bad: rds.modify_db_cluster(
            DBClusterIdentifier=ident, Port=p, ApplyImmediately=True
        ))
        want = (
            "InvalidParameterValue", f"Invalid endpoint port {bad}. Valid range is: 1150-65535 "
        )
        assert got == want, f"Port {bad}: unexpected refusal {got!r}"
        kept = _settled(ctx, rds, ident, lambda c: c["Status"] == "available", "available")
        assert kept["Port"] == _START_PORT, f"a refused port changed the cluster: {kept['Port']!r}"

    for good in (1150, 65535):
        rds.modify_db_cluster(DBClusterIdentifier=ident, Port=good, ApplyImmediately=True)
        _settled(
            ctx, rds, ident, lambda c, p=good: c["Status"] == "available" and c["Port"] == p,
            f"available on port {good}",
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
