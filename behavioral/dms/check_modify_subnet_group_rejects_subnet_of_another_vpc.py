"""modify-subnet-group-rejects-subnet-of-another-vpc."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-subnet-group-rejects-subnet-of-another-vpc"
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


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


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


def _create_group(dms, name: str, subnets: list[str], tag) -> None:
    """CreateReplicationSubnetGroup, retried while a just-created service role propagates."""
    pause = 2.0
    for attempt in range(1, 11):
        try:
            dms.create_replication_subnet_group(
                ReplicationSubnetGroupIdentifier=name,
                ReplicationSubnetGroupDescription="billing replication subnets",
                SubnetIds=subnets,
                Tags=tag,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedFault" or attempt == 10:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _subnet_set(dms, name: str) -> set[str]:
    found = dms.describe_replication_subnet_groups(
        Filters=[{"Name": "replication-subnet-group-id", "Values": [name]}]
    )["ReplicationSubnetGroups"]
    assert len(found) == 1, f"a filter on {name!r} returned {len(found)} groups: {found!r}"
    return {s["SubnetIdentifier"] for s in found[0]["Subnets"]}


def _settle(read, want, budget_s: float = 60.0):
    """``read()`` polled until it equals ``want``; raises when the budget runs out first."""
    stop = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"still {got!r} after {budget_s} s, expected {want!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyReplicationSubnetGroup refuses a subnet of another VPC with
    InvalidParameterValueException and leaves the group's subnets as they were, while the
    same list with a subnet of the group's own VPC in its place is accepted.
    """
    dms = ctx.client("dms")
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    zone_a, zone_b = _two_zones(ec2)
    _ensure_service_role(ctx.client("iam"))

    def network(cidr_prefix: str, layout) -> tuple[str, list[str]]:
        vpc = ec2.create_vpc(
            CidrBlock=f"{cidr_prefix}.0.0/16",
            TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
        )["Vpc"]["VpcId"]
        ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
        ids = []
        for third, zone in layout:
            sid = ec2.create_subnet(
                VpcId=vpc, CidrBlock=f"{cidr_prefix}.{third}.0/24", AvailabilityZone=zone,
                TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
            )["Subnet"]["SubnetId"]
            ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                     "InvalidSubnetID.NotFound"))
            ids.append(sid)
        return vpc, ids

    own_vpc, (own_a, own_b, own_a2) = network("10.63", [(1, zone_a), (2, zone_b), (3, zone_a)])
    foreign_vpc, (foreign_a,) = network("10.64", [(1, zone_a)])

    name = ctx.unique_name("sim2real-behav-dms-xvpc-").lower()
    _create_group(dms, name, [own_a, own_b], tag)
    ctx.on_cleanup(_teardown(
        lambda n=name: dms.delete_replication_subnet_group(ReplicationSubnetGroupIdentifier=n),
        "ResourceNotFoundFault",
    ))
    assert _subnet_set(dms, name) == {own_a, own_b}, "the new group does not hold its two subnets"

    got = _refused(lambda: dms.modify_replication_subnet_group(
        ReplicationSubnetGroupIdentifier=name, SubnetIds=[foreign_a, own_b]
    ))
    # AWS joins the two VPC ids with no space after "than".
    expected = (
        "InvalidParameterValueException",
        f"Subnet has different VPC Id: {own_vpc} than{foreign_vpc}",
    )
    assert got == expected, (
        f"a subnet list spanning two VPCs was refused as {got!r}, expected {expected!r}"
    )
    kept = _subnet_set(dms, name)
    assert kept == {own_a, own_b}, f"after the refused modify the group holds {sorted(kept)!r}"

    dms.modify_replication_subnet_group(
        ReplicationSubnetGroupIdentifier=name, SubnetIds=[own_a2, own_b]
    )
    moved = _settle(lambda: _subnet_set(dms, name), {own_a2, own_b})
    assert moved == {own_a2, own_b}, f"the same-VPC modify left the group with {sorted(moved)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
