"""modify-subnet-group-rejects-a-deleted-subnet."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-subnet-group-rejects-a-deleted-subnet"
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
                ReplicationSubnetGroupDescription="payments replication subnets",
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
    """ModifyReplicationSubnetGroup refuses a subnet list naming a deleted subnet with
    ResourceNotFoundFault and leaves the group's subnets as they were, while a live subnet
    in the same zone is accepted.
    """
    dms = ctx.client("dms")
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    zone_a, zone_b = _two_zones(ec2)
    _ensure_service_role(ctx.client("iam"))

    vpc = ec2.create_vpc(
        CidrBlock="10.94.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    made = []
    for cidr, zone in (("10.94.1.0/24", zone_a), ("10.94.2.0/24", zone_b),
                       ("10.94.3.0/24", zone_a), ("10.94.4.0/24", zone_a)):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        made.append(sid)
    a_one, b_one, a_live, a_gone = made

    ec2.delete_subnet(SubnetId=a_gone)
    gone = _settle(lambda: ec2.describe_subnets(
        Filters=[{"Name": "subnet-id", "Values": [a_gone]}])["Subnets"], [])
    assert gone == [], f"the deleted subnet still describes as {gone!r}"

    name = ctx.unique_name("sim2real-behav-dms-dead-").lower()
    _create_group(dms, name, [a_one, b_one], tag)
    ctx.on_cleanup(_teardown(
        lambda n=name: dms.delete_replication_subnet_group(ReplicationSubnetGroupIdentifier=n),
        "ResourceNotFoundFault",
    ))
    assert _subnet_set(dms, name) == {a_one, b_one}, "the new group does not hold its two subnets"

    got = _refused(lambda: dms.modify_replication_subnet_group(
        ReplicationSubnetGroupIdentifier=name, SubnetIds=[a_gone, b_one]
    ))
    code, message = got
    # The message carries EC2's own request id and the sent ids in no fixed order.
    listed = re.match(r"Some of the subnet id\(s\) are invalid: \[([^\]]*)\]", message)
    assert listed, f"a deleted subnet was refused with message {message!r}"
    named = {part.strip() for part in listed.group(1).split(",")}
    assert named == {a_gone, b_one}, f"the refusal listed subnets {sorted(named)!r}"
    masked = re.sub(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", "<rid>",
                    message[listed.end():])
    expected = (
        "ResourceNotFoundFault",
        f":The subnet ID '{a_gone}' does not exist (Service: AmazonEC2; Status Code: 400; "
        "Error Code: InvalidSubnetID.NotFound; Request ID: <rid>; Proxy: null), rid=<rid>",
    )
    assert (code, masked) == expected, (
        f"a deleted subnet was refused as {(code, masked)!r}, expected {expected!r}"
    )
    kept = _subnet_set(dms, name)
    assert kept == {a_one, b_one}, f"after the refused modify the group holds {sorted(kept)!r}"

    dms.modify_replication_subnet_group(
        ReplicationSubnetGroupIdentifier=name, SubnetIds=[a_live, b_one]
    )
    moved = _settle(lambda: _subnet_set(dms, name), {a_live, b_one})
    assert moved == {a_live, b_one}, f"the live-subnet modify left the group with {sorted(moved)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
