"""cluster-subnet-group-naming-a-deleted-subnet-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-subnet-group-naming-a-deleted-subnet-rejected"
GROUP = "networking"
SERVICES = ["ec2", "redshift"]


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` draws; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _subnet_gone(ec2, sid: str) -> bool:
    try:
        ec2.describe_subnets(SubnetIds=[sid])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSubnetID.NotFound":
            return True
        raise
    return False


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subnet deleted in EC2 is refused by CreateClusterSubnetGroup while a live sibling subnet
    of the same VPC is accepted, and the refused group is never created.
    """
    ec2, rs = ctx.client("ec2"), ctx.client("redshift")
    label = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": label}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    live, doomed = [], []
    for cidr, into in (("10.73.1.0/24", live), ("10.73.2.0/24", doomed)):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zone,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": label}]
                                )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), f"CreateSubnet returned SubnetId {sid!r}"
        into.append(sid)

    kept = ctx.unique_name("sim2real-xsvc-keep-").lower()
    rs.create_cluster_subnet_group(ClusterSubnetGroupName=kept, Description="sim2real live subnet",
                                   SubnetIds=live, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=kept),
                             "ClusterSubnetGroupNotFoundFault"))
    group = rs.describe_cluster_subnet_groups(ClusterSubnetGroupName=kept)["ClusterSubnetGroups"][0]
    assert group["VpcId"] == vpc, "the accepted group names another VPC than its subnet's"
    assert [(s["SubnetIdentifier"], s["SubnetAvailabilityZone"]["Name"]) for s in group["Subnets"]] \
        == [(live[0], zone)], f"the accepted group lists {group['Subnets']!r}"

    ec2.delete_subnet(SubnetId=doomed[0])
    deadline = time.monotonic() + 120
    while not _subnet_gone(ec2, doomed[0]):
        assert time.monotonic() < deadline, "EC2 still describes the deleted subnet after 120s"
        time.sleep(2)

    refused = ctx.unique_name("sim2real-xsvc-gone-").lower()
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=refused),
        "ClusterSubnetGroupNotFoundFault"))
    got = _refusal(lambda: rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=refused, Description="sim2real deleted subnet",
        SubnetIds=doomed, Tags=[{"Key": "sim2real", "Value": CHECK}]))
    assert got == ("InvalidParameterValue", f"Some input subnets in :[{doomed[0]}] are invalid."), (
        f"a deleted subnet drew {got!r}")

    absent = _refusal(lambda: rs.describe_cluster_subnet_groups(ClusterSubnetGroupName=refused))
    assert absent == (
        "ClusterSubnetGroupNotFoundFault", f"Cluster Subnet group '{refused}' not found."), (
        f"the refused group reads back as {absent!r}")
    again = rs.describe_cluster_subnet_groups(ClusterSubnetGroupName=kept)["ClusterSubnetGroups"]
    assert [s["SubnetIdentifier"] for s in again[0]["Subnets"]] == live, (
        f"the accepted group changed to {again[0]['Subnets']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
