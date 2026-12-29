"""create-cluster-password-forbidden-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-password-forbidden-characters-rejected"
GROUP = "cluster-validation"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_PASSWORD_MEMBER = "MasterUserPassword"
_PASSWORD_RULE = (
    f"The parameter {_PASSWORD_MEMBER} is not a valid password. "
    "Only printable ASCII characters besides '/', '@', '\"', ' ' may be used."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _network(ctx, ec2, rds, prefix: str) -> str:
    """A VPC of the check's own with two subnets in two zones, and a DB subnet group over them."""
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region lists {zones!r}; a DB subnet group needs two zones"
    name_tag = [{"Key": "Name", "Value": prefix}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": name_tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.71.{index}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": name_tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(
            lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"
        ))
        subnet_ids.append(subnet_id)
    rds.create_db_subnet_group(
        DBSubnetGroupName=prefix, DBSubnetGroupDescription="sim2real subnet group",
        SubnetIds=subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(_teardown(
        lambda g=prefix: rds.delete_db_subnet_group(DBSubnetGroupName=g),
        "DBSubnetGroupNotFoundFault",
    ))
    return prefix


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDBCluster refuses an admin password holding '/', '"', '@' or a space and creates no
    cluster, while a password of the same length without them passes that rule.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBCluster.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    cluster_id = ctx.unique_name("sim2real-pwchk-").lower()
    missing_params = ctx.unique_name("sim2real-noparams-").lower()
    subnet_group = _network(ctx, ec2, rds, ctx.unique_name("sim2real-pwnet-").lower())

    # The refused requests are otherwise complete, so a target that took the password would create
    # the cluster; its delete is registered for that case.
    ctx.on_cleanup(_teardown(
        lambda c=cluster_id: rds.delete_db_cluster(DBClusterIdentifier=c, SkipFinalSnapshot=True),
        "DBClusterNotFoundFault",
    ))

    def create(password: str, **extra):
        return rds.create_db_cluster(
            DBClusterIdentifier=cluster_id, Engine=_ENGINE, MasterUsername="app_admin",
            MasterUserPassword=password, DBSubnetGroupName=subnet_group, Tags=_TAGS, **extra,
        )

    for bad in ("Sim2Real/pass91", 'Sim2Real"pass91', "Sim2Real@pass91", "Sim2Real pass91"):
        got = _refusal(lambda p=bad: create(p))
        assert got == ("InvalidParameterValue", _PASSWORD_RULE), (
            f"password {bad!r} was answered {got!r}, expected InvalidParameterValue and the rule"
        )

    absent = _refusal(lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id))
    assert absent == ("DBClusterNotFoundFault", f"DBCluster {cluster_id} not found."), (
        f"after the refused passwords the cluster read answered {absent!r}, expected it not found"
    )

    # The legal neighbour, '#' in place of the forbidden character, passes the password rule and is
    # stopped by the next check, a cluster parameter group that does not exist.
    control = _refusal(lambda: create("Sim2Real#pass91", DBClusterParameterGroupName=missing_params))
    assert control == (
        "DBClusterParameterGroupNotFound",
        f"DBClusterParameterGroup not found: {missing_params}",
    ), f"the legal password was answered {control!r}, expected the missing parameter group's fault"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
