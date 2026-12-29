"""create-cluster-reserved-admin-username-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-reserved-admin-username-rejected"
GROUP = "input-validation"
SERVICES = ["rds"]

_RESERVED = "rdsadmin"


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``fn`` raises; an accepted request fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {result!r}")


def _drop_if_made(rds, cluster_id: str) -> None:
    """Remove a cluster the refused create should never have made; absent is the expected case."""
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return
        raise
    delay = 2.0
    deadline = time.monotonic() + 900.0
    while time.monotonic() < deadline:
        try:
            rds.describe_db_clusters(DBClusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)
    raise AssertionError(f"cluster {cluster_id} still present 900 s after its delete")


def _drop_subnet_group(rds, name: str) -> None:
    """Delete the subnet group, waiting out a cluster that still releases it."""
    for attempt in range(8):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2**attempt, 60.0))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDBCluster refuses an admin user name the engine reserves, and makes no cluster; a legal
    name in the same request gets past that rule to the next one (a too-short password).

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBCluster.html
    """
    rds = ctx.client("rds")
    group = ctx.unique_name("sim2real-rusg-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real reserved user name",
        SubnetIds=ctx.network().subnet_ids,
        Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, group))

    def _create(cluster_id: str, user: str, password: str):
        return lambda: rds.create_db_cluster(
            DBClusterIdentifier=cluster_id,
            Engine="aurora-postgresql",
            MasterUsername=user,
            MasterUserPassword=password,
            DBSubnetGroupName=group,
            Tags=tag,
        )

    # Control: a legal user name passes the name rule and reaches the password length rule.
    control_id = ctx.unique_name("sim2real-ruc-")
    ctx.on_cleanup(lambda: _drop_if_made(rds, control_id))
    got = _refusal(_create(control_id, "clusterowner", "short7c"))
    assert got == (
        "InvalidParameterValue",
        "The parameter MasterUserPassword is not a valid password because it is shorter than "
        "8 characters.",
    ), f"a legal user name with a 7-character password was refused with {got!r}"

    reserved_id = ctx.unique_name("sim2real-rur-")
    ctx.on_cleanup(lambda: _drop_if_made(rds, reserved_id))
    got = _refusal(_create(reserved_id, _RESERVED, ctx.unique_name("Pw")))
    assert got == (
        "InvalidParameterValue",
        "MasterUsername rdsadmin cannot be used as it is a reserved word used by the engine",
    ), f"the reserved user name {_RESERVED!r} was refused with {got!r}"

    for cluster_id in (reserved_id, control_id):
        absent = _refusal(lambda c=cluster_id: rds.describe_db_clusters(DBClusterIdentifier=c))
        assert absent == ("DBClusterNotFoundFault", f"DBCluster {cluster_id} not found."), (
            f"a refused create left a readable cluster or answered {absent!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
