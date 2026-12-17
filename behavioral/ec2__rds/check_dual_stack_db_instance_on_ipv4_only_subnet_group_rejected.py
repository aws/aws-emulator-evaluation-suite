"""dual-stack-db-instance-on-ipv4-only-subnet-group-rejected."""
from __future__ import annotations

import ipaddress
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dual-stack-db-instance-on-ipv4-only-subnet-group-rejected"
GROUP = "dual-stack"
SERVICES = ["ec2", "rds"]

_VPC_CIDR = "10.91.0.0/16"
_SUBNET_CIDRS = ("10.91.10.0/24", "10.91.20.0/24")


def _teardown(undo, *not_found):
    """A cleanup that raises unless the delete succeeded or the resource is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, *, what, budget_s=180.0):
    """Read until ``done(value)`` holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2.0)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_instance(rds, ident):
    rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                           DeleteAutomatedBackups=True)
    rds.get_waiter("db_instance_deleted").wait(
        DBInstanceIdentifier=ident, WaiterConfig={"Delay": 2, "MaxAttempts": 300})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDBInstance with NetworkType DUAL is refused while the DB subnet group's EC2 subnets
    carry no IPv6 blocks, and no instance exists; the same group's SupportedNetworkTypes gains
    DUAL once they do.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-xsvc-dual").lower()
    tagged = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned {vpc_id!r}"
    vpc_v6 = _poll(
        lambda: [a["Ipv6CidrBlock"] for a in
                 ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", [])
                 if a["Ipv6CidrBlockState"]["State"] == "associated"],
        bool, what=f"an Amazon-provided IPv6 block on {vpc_id}")[0]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"two availability zones are needed, found {zones!r}"
    subnets = []
    for zone, cidr in zip(zones[:2], _SUBNET_CIDRS):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
                                TagSpecifications=tagged("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        assert sid.startswith("subnet-"), f"CreateSubnet returned {sid!r}"
        subnets.append(sid)

    group = rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real IPv4-only subnet group",
        SubnetIds=subnets, Tags=[{"Key": "sim2real", "Value": CHECK}])["DBSubnetGroup"]
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
                             "DBSubnetGroupNotFoundFault"))
    assert sorted(group.get("SupportedNetworkTypes") or []) == ["IPV4"], (
        f"IPv4-only subnets give SupportedNetworkTypes {group.get('SupportedNetworkTypes')!r}"
    )

    ident = name
    request = dict(
        DBInstanceIdentifier=ident, Engine="postgres", DBInstanceClass="db.t4g.micro",
        AllocatedStorage=20, MasterUsername="sim2realadmin",
        MasterUserPassword=secrets.token_hex(16), DBSubnetGroupName=name, NetworkType="DUAL",
        PubliclyAccessible=False, BackupRetentionPeriod=0,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def create():
        made = rds.create_db_instance(**request)
        # Accepted where it must be refused: delete it before failing.
        ctx.on_cleanup(_teardown(lambda: _delete_instance(rds, ident), "DBInstanceNotFound"))
        return made["DBInstance"]["DBInstanceStatus"]

    got = _refusal(create)
    expected = (f"The specified network type DUAL isn't supported by the {name} DB subnet group. "
                "Use one of the [IPV4] network types with the DB subnet group.")
    assert got == ("NetworkTypeNotSupported", expected), (
        f"CreateDBInstance DUAL on an IPv4-only subnet group answered {got!r}"
    )
    absent = _refusal(lambda: rds.describe_db_instances(DBInstanceIdentifier=ident))
    assert absent == ("DBInstanceNotFound", f"DBInstance {ident} not found."), (
        f"after the refusal DescribeDBInstances answered {absent!r}"
    )

    # Control: the same group lists DUAL among its SupportedNetworkTypes once both EC2 subnets
    # carry IPv6 blocks.
    blocks = list(ipaddress.ip_network(vpc_v6).subnets(new_prefix=64))
    for index, sid in enumerate(subnets, start=1):
        ec2.associate_subnet_cidr_block(SubnetId=sid, Ipv6CidrBlock=str(blocks[index]))
    _poll(lambda: sorted(rds.describe_db_subnet_groups(DBSubnetGroupName=name)["DBSubnetGroups"][0]
                         .get("SupportedNetworkTypes") or []),
          lambda t: t == ["DUAL", "IPV4"],
          what="SupportedNetworkTypes ['DUAL', 'IPV4'] once every subnet has an IPv6 block")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
