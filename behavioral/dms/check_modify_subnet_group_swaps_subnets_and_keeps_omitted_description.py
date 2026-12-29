"""modify-subnet-group-swaps-subnets-and-keeps-omitted-description."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-subnet-group-swaps-subnets-and-keeps-omitted-description"
GROUP = "replication-subnet-group"
SERVICES = ["dms"]

# DMS resolves this service role by its fixed name before it reads a VPC's subnets; the
# name is account-wide, so a run adopts an existing one and never deletes it.
_SERVICE_ROLE = "dms-vpc-role"
_EC2_READS = [
    "ec2:CreateNetworkInterface",
    "ec2:DeleteNetworkInterface",
    "ec2:DescribeAvailabilityZones",
    "ec2:DescribeDhcpOptions",
    "ec2:DescribeInternetGateways",
    "ec2:DescribeNetworkInterfaces",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeSubnets",
    "ec2:DescribeVpcs",
    "ec2:ModifyNetworkInterfaceAttribute",
]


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


def _ensure_service_role(iam) -> None:
    """Adopt the fixed-name DMS VPC role, or create it with an inline EC2 policy."""
    try:
        iam.get_role(RoleName=_SERVICE_ROLE)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "dms.amazonaws.com"}}],
    }
    try:
        iam.create_role(RoleName=_SERVICE_ROLE, AssumeRolePolicyDocument=json.dumps(trust))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityAlreadyExists":
            return
        raise
    grants = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": _EC2_READS, "Resource": "*"}]}
    iam.put_role_policy(RoleName=_SERVICE_ROLE, PolicyName="vpc-management",
                        PolicyDocument=json.dumps(grants))


def _two_zones(ec2) -> list[str]:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the Region offered zones {zones!r}; two are needed"
    return zones[:2]


def _create_group(dms, name: str, description: str, subnets: list[str], tag) -> dict:
    """CreateReplicationSubnetGroup, retried while a just-created service role propagates."""
    pause = 2.0
    for attempt in range(1, 11):
        try:
            return dms.create_replication_subnet_group(
                ReplicationSubnetGroupIdentifier=name,
                ReplicationSubnetGroupDescription=description,
                SubnetIds=subnets,
                Tags=tag,
            )["ReplicationSubnetGroup"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedFault" or attempt == 10:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("the create loop neither returned nor raised")


def _read_group(dms, name: str) -> dict:
    found = dms.describe_replication_subnet_groups(
        Filters=[{"Name": "replication-subnet-group-id", "Values": [name]}]
    )["ReplicationSubnetGroups"]
    assert len(found) == 1, f"a filter on {name!r} returned {len(found)} groups: {found!r}"
    return found[0]


def _members(group: dict) -> dict[str, str]:
    return {s["SubnetIdentifier"]: s["SubnetAvailabilityZone"]["Name"] for s in group["Subnets"]}


def _settle(read, done, budget_s: float = 60.0):
    """``read()`` polled until ``done`` holds for it; raises when the budget runs out first."""
    stop = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"the read never settled in {budget_s} s; last read {got!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyReplicationSubnetGroup replaces the group's subnet set with exactly the list sent and
    its description with the one sent; a later modify that omits the description keeps it.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_ModifyReplicationSubnetGroup.html
    """
    dms = ctx.client("dms")
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    first_zone, second_zone = _two_zones(ec2)
    _ensure_service_role(ctx.client("iam"))

    vpc = ec2.create_vpc(
        CidrBlock="10.41.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    layout = [("10.41.10.0/24", first_zone), ("10.41.20.0/24", second_zone),
              ("10.41.30.0/24", first_zone)]
    subnets = []
    for cidr, zone in layout:
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    left, right, spare = subnets

    name = ctx.unique_name("sim2real-behav-dms-msg-").lower()
    _create_group(dms, name, "orders replication subnets", [left, right], tag)
    ctx.on_cleanup(_teardown(
        lambda n=name: dms.delete_replication_subnet_group(ReplicationSubnetGroupIdentifier=n),
        "ResourceNotFoundFault",
    ))
    before = _read_group(dms, name)
    assert _members(before) == {left: first_zone, right: second_zone}, (
        f"the new group holds {_members(before)!r}"
    )

    dms.modify_replication_subnet_group(
        ReplicationSubnetGroupIdentifier=name,
        ReplicationSubnetGroupDescription="orders replication subnets, moved",
        SubnetIds=[spare, right],
    )
    swapped = _settle(lambda: _read_group(dms, name),
                      lambda g: _members(g) == {spare: first_zone, right: second_zone})
    assert _members(swapped) == {spare: first_zone, right: second_zone}, (
        f"after replacing {left!r} with {spare!r} the group holds {_members(swapped)!r}"
    )
    assert swapped["ReplicationSubnetGroupDescription"] == "orders replication subnets, moved", (
        f"the modified description reads {swapped['ReplicationSubnetGroupDescription']!r}"
    )
    assert swapped["VpcId"] == vpc, f"the modified group reports VPC {swapped['VpcId']!r}"

    dms.modify_replication_subnet_group(
        ReplicationSubnetGroupIdentifier=name, SubnetIds=[left, right, spare]
    )
    widened = _settle(lambda: _read_group(dms, name), lambda g: len(g["Subnets"]) == 3)
    assert _members(widened) == {left: first_zone, right: second_zone, spare: first_zone}, (
        f"after sending all three subnets the group holds {_members(widened)!r}"
    )
    assert widened["ReplicationSubnetGroupDescription"] == "orders replication subnets, moved", (
        "a modify without a description changed it to "
        f"{widened['ReplicationSubnetGroupDescription']!r}"
    )
    assert widened["SubnetGroupStatus"] == "Complete", (
        f"the widened group reports status {widened['SubnetGroupStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
