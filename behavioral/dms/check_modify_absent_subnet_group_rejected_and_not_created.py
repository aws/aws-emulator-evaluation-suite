"""modify-absent-subnet-group-rejected-and-not-created."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-absent-subnet-group-rejected-and-not-created"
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
                ReplicationSubnetGroupDescription="audit replication subnets",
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
    """ModifyReplicationSubnetGroup naming a group that does not exist is refused with
    ResourceNotFoundFault and creates no group, while the same subnets modify an existing group.
    """
    dms = ctx.client("dms")
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    zone_a, zone_b = _two_zones(ec2)
    _ensure_service_role(ctx.client("iam"))

    vpc = ec2.create_vpc(
        CidrBlock="10.71.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    made = []
    for cidr, zone in (("10.71.1.0/24", zone_a), ("10.71.2.0/24", zone_b),
                       ("10.71.3.0/24", zone_b)):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        made.append(sid)
    first, second, third = made

    real = ctx.unique_name("sim2real-behav-dms-real-").lower()
    _create_group(dms, real, [first, second], tag)
    ctx.on_cleanup(_teardown(
        lambda n=real: dms.delete_replication_subnet_group(ReplicationSubnetGroupIdentifier=n),
        "ResourceNotFoundFault",
    ))

    absent = ctx.unique_name("sim2real-behav-dms-none-").lower()
    # Should the target create the group instead of refusing, the cleanup removes it.
    ctx.on_cleanup(_teardown(
        lambda n=absent: dms.delete_replication_subnet_group(ReplicationSubnetGroupIdentifier=n),
        "ResourceNotFoundFault",
    ))
    got = _refused(lambda: dms.modify_replication_subnet_group(
        ReplicationSubnetGroupIdentifier=absent, SubnetIds=[first, third]
    ))
    expected = ("ResourceNotFoundFault", f"Replication Subnet Group '{absent}' does not exist.")
    assert got == expected, (
        f"modifying an absent group was refused as {got!r}, expected {expected!r}"
    )
    listed = dms.describe_replication_subnet_groups(
        Filters=[{"Name": "replication-subnet-group-id", "Values": [absent]}]
    )["ReplicationSubnetGroups"]
    assert listed == [], f"the refused modify left a group behind: {listed!r}"

    dms.modify_replication_subnet_group(
        ReplicationSubnetGroupIdentifier=real, SubnetIds=[first, third]
    )
    replaced = _settle(lambda: _subnet_set(dms, real), {first, third})
    assert replaced == {first, third}, (
        f"the same subnets left the existing group with {sorted(replaced)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
