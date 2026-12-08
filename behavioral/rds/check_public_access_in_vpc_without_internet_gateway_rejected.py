"""public-access-in-vpc-without-internet-gateway-rejected."""
from __future__ import annotations

import ipaddress
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'public-access-in-vpc-without-internet-gateway-rejected'
GROUP = 'network-placement'
SERVICES = ['rds']

_TAG = {"Key": "sim2real", "Value": "rds-public-access-no-igw"}
_CLASS = "db.t4g.micro"
_REFUSAL = (
    "Cannot create a publicly accessible DBInstance. "
    "The specified VPC has no internet gateway attached.Update the VPC and then try again"
)
def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _budget(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else max(0.0, min(default, left - 30))


def _wait_status(rds, ident: str, want: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        inst = rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
        if inst["DBInstanceStatus"] == want:
            return inst
        if time.monotonic() > deadline:
            raise AssertionError(
                f"instance status was {inst['DBInstanceStatus']!r}, not {want!r}, after {budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _delete_instance(ctx, rds, ident: str) -> None:
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    deadline = time.monotonic() + _budget(ctx, 1200)
    pause = 2.0
    while True:
        try:
            rds.describe_db_instances(DBInstanceIdentifier=ident)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance {ident!r} still present when the cleanup budget ran out")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _await_enis_clear(ctx, ec2, subnet_id: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 600)
    pause = 2.0
    while ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"subnet {subnet_id!r} still holds network interfaces")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _gatewayless_subnet_group(ctx, ec2, rds) -> tuple[str, str, list[str]]:
    """A DB subnet group over two zones of a VPC that has no internet gateway attached."""
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"region has {len(zones)} available zone(s); a subnet group needs 2"
    block = next(ipaddress.ip_network(ctx.network().cidr).subnets(new_prefix=24))
    vpc_id = ec2.create_vpc(
        CidrBlock=str(block), TagSpecifications=[{"ResourceType": "vpc", "Tags": [_TAG]}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    subnet_ids = []
    for zone, cidr in zip(zones[:2], block.subnets(new_prefix=28)):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=str(cidr), AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
        )["Subnet"]["SubnetId"]

        def _drop(s=sid):
            _await_enis_clear(ctx, ec2, s)
            _teardown(lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")()

        ctx.on_cleanup(_drop)
        assert sid.startswith("subnet-"), f"CreateSubnet returned id {sid!r}"
        subnet_ids.append(sid)

    group = ctx.unique_name("sim2real-noigw-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real subnets without a gateway",
        SubnetIds=subnet_ids, Tags=[_TAG],
    )
    ctx.on_cleanup(_teardown(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault"
    ))
    gateways = ec2.describe_internet_gateways(
        Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}]
    )["InternetGateways"]
    assert gateways == [], f"the new VPC already has {len(gateways)} internet gateway(s) attached"
    return vpc_id, group, subnet_ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DB instance in a VPC with no internet gateway is refused public access at create and at
    modify; the refused create leaves no instance, the identical private create succeeds, and the
    refused modify leaves the instance private and available.
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    vpc_id, group, subnet_ids = _gatewayless_subnet_group(ctx, ec2, rds)

    ident = ctx.unique_name("sim2real-noigw-db-")
    db_user = "appuser"
    db_password = secrets.token_hex(16)

    def create(public: bool):
        return rds.create_db_instance(
            DBInstanceIdentifier=ident, Engine="postgres", DBInstanceClass=_CLASS,
            AllocatedStorage=20, MasterUsername=db_user, MasterUserPassword=db_password,
            DBSubnetGroupName=group, PubliclyAccessible=public, BackupRetentionPeriod=0,
            MultiAZ=False, DeletionProtection=False, Tags=[_TAG],
        )

    code, message = _error(lambda: create(True))
    assert code == "InvalidVPCNetworkStateFault", f"public create in a gateway-less VPC gave {code!r}"
    assert message == _REFUSAL, f"public create was refused with message {message!r}"

    code, _ = _error(lambda: rds.describe_db_instances(DBInstanceIdentifier=ident))
    assert code == "DBInstanceNotFound", f"after the refused create, describing it gave {code!r}"

    created = create(False)["DBInstance"]
    ctx.on_cleanup(lambda: _delete_instance(ctx, rds, ident))
    assert created["DBInstanceIdentifier"] == ident, (
        f"private twin was created as {created['DBInstanceIdentifier']!r}"
    )

    inst = _wait_status(rds, ident, "available", _budget(ctx, 1200))
    assert inst["PubliclyAccessible"] is False, f"private twin reports {inst['PubliclyAccessible']!r}"
    assert inst["DBSubnetGroup"]["VpcId"] == vpc_id, "private twin is not in the gateway-less VPC"
    placed = {s["SubnetIdentifier"] for s in inst["DBSubnetGroup"]["Subnets"]}
    assert placed == set(subnet_ids), f"private twin's subnet group holds {len(placed)} other subnet(s)"

    code, message = _error(lambda: rds.modify_db_instance(
        DBInstanceIdentifier=ident, PubliclyAccessible=True, ApplyImmediately=True
    ))
    assert code == "InvalidVPCNetworkStateFault", f"modify to public in a gateway-less VPC gave {code!r}"
    assert message == _REFUSAL, f"modify to public was refused with message {message!r}"

    after = rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    assert after["PubliclyAccessible"] is False, (
        f"after the refused modify the instance reports PubliclyAccessible={after['PubliclyAccessible']!r}"
    )
    assert after["DBInstanceStatus"] == "available", (
        f"after the refused modify the instance status is {after['DBInstanceStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
