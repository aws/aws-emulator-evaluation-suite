"""ec2mr-xrg-same-vpc-grouping-derives-connectivity-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-xrg-same-vpc-grouping-derives-connectivity-set"
GROUP = 'cross-region-instance-inventory'
SERVICES = ['ec2']

# Waiter bound for launch and termination of three instances.
_INSTANCE_DEADLINE_S = 600
#: All teardowns of one run share one retry deadline: budget.cleanup_timeout('behavioral/ec2').
_CLEANUP_S = 900.0
_CLEANUP_DEADLINES: dict = {}


def _latest_al2023(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"], Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert len(images) > 0, "no available al2023 x86_64 AMI is published to this account"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _offered_azs(ec2, instance_type: str, *, ctx) -> list[str]:
    """The AZs that actually offer the type. Never hardcode and never omit: a subnet created with
    no AZ can land on one that does not offer it, and the launch then fails Unsupported."""
    offerings = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}, {"Name": "location", "Values": ctx.network().availability_zones}],
    )["InstanceTypeOfferings"]
    return sorted(o["Location"] for o in offerings)


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: an EC2 resource's only cleanup handle is its tag."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-xrg"}]}]


def _cleanup_deadline(ctx) -> float:
    """The monotonic instant all of this run's teardowns stop retrying at."""
    hit = _CLEANUP_DEADLINES.get(id(ctx))
    if not hit or hit[0] is not ctx:
        hit = (ctx, time.monotonic() + _CLEANUP_S)
        _CLEANUP_DEADLINES[id(ctx)] = hit
    return hit[1]


def _delete_net(ctx, delete, gone_code: str) -> None:
    """Run a subnet/VPC delete; a terminated instance's ENI can still be releasing, so retry
    DependencyViolation every 2 s to the cleanup deadline. Only the not-found code means gone."""
    deadline = _cleanup_deadline(ctx)
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Grouping running instances by VpcId yields the two in a purpose-built VPC as one set.

    The instance in the shared network VPC is excluded; reservations must flatten without loss.
    """
    ec2 = ctx.client("ec2")
    instance_type = "t3.micro"
    ami = _latest_al2023(ec2)
    azs = _offered_azs(ec2, instance_type, ctx=ctx)
    assert len(azs) > 0, f"no availability zone in {ctx.region!r} offers {instance_type}"
    az = azs[0]

    marker = ctx.unique_name("sim2real-xrg-conn-")
    tags = [{"Key": "sim2real-xrg-marker", "Value": marker}]
    mine = [{"Name": "tag:sim2real-xrg-marker", "Values": [marker]}]

    # --- the purpose-built VPC: two instances that DO share connectivity ------------------- #
    shared_vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ctx, lambda: ec2.delete_vpc(VpcId=shared_vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[shared_vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )

    shared_subnet = ec2.create_subnet(
        VpcId=shared_vpc, CidrBlock="10.83.1.0/24", AvailabilityZone=az,
        TagSpecifications=_tagspec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_net(
        ctx, lambda: ec2.delete_subnet(SubnetId=shared_subnet), "InvalidSubnetID.NotFound"))

    # --- the region shared network: one instance that does NOT ------------------------------- #
    defaults = [v["VpcId"] for v in ec2.describe_vpcs(
        Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]
    )["Vpcs"]]
    assert len(defaults) == 1, (
        f"{ctx.region} reports {len(defaults)} shared network VPC(s) {defaults!r}, expected one"
    )
    default_vpc = defaults[0]

    default_subnets = [
        s["SubnetId"] for s in ec2.describe_subnets(Filters=[
            {"Name": "vpc-id", "Values": [default_vpc]},
            {"Name": "availability-zone", "Values": azs}, {"Name": "subnet-id", "Values": ctx.network().subnet_ids},
        ])["Subnets"]
    ]
    assert len(default_subnets) > 0, (
        f"the run's shared network {default_vpc!r} has no subnet in an {instance_type}-offering zone "
        f"{azs!r}, so the excluded-class instance cannot be placed"
    )

    launched: list[str] = []

    def _terminate_net() -> None:
        """Registered before the first launch: LIFO runs it before the subnet and VPC deletes,
        which cannot succeed while an instance still holds an ENI in them."""
        _cleanup_deadline(ctx)
        if not launched:
            return
        try:
            ec2.terminate_instances(InstanceIds=launched)
            ec2.get_waiter("instance_terminated").wait(
                InstanceIds=launched,
                WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
            )
        except Exception as exc:  # noqa: BLE001 - only a not-found is tolerated
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if teardown_code not in ("InvalidInstanceID.NotFound",):
                raise RuntimeError(f"instances {launched} not terminated: {exc}") from exc

    ctx.on_cleanup(_terminate_net)

    shared_run = ec2.run_instances(
        ImageId=ami, InstanceType=instance_type, MinCount=2, MaxCount=2,
        SubnetId=shared_subnet,
        TagSpecifications=[{"ResourceType": "instance", "Tags": tags}],
    )
    shared_ids = sorted(i["InstanceId"] for i in shared_run["Instances"])
    launched.extend(shared_ids)

    lone_run = ec2.run_instances(
        ImageId=ami, InstanceType=instance_type, MinCount=1, MaxCount=1,
        SubnetId=default_subnets[0],
        TagSpecifications=[{"ResourceType": "instance", "Tags": tags}],
    )
    lone_id = lone_run["Instances"][0]["InstanceId"]
    launched.append(lone_id)

    ec2.get_waiter("instance_running").wait(
        InstanceIds=launched,
        WaiterConfig={"Delay": 2, "MaxAttempts": _INSTANCE_DEADLINE_S // 2},
    )

    # --- the derivation, over the flattened reservation nesting --------------------------- #
    reservations = ec2.describe_instances(
        Filters=mine + [{"Name": "instance-state-name", "Values": ["running"]}]
    )["Reservations"]
    flat = [i for r in reservations for i in r["Instances"]]
    assert sorted(i["InstanceId"] for i in flat) == sorted(launched), (
        f"the running inventory flattened to {sorted(i['InstanceId'] for i in flat)!r}, expected "
        f"the three launched instances {sorted(launched)!r} — Reservations[].Instances[] must "
        f"flatten without losing or duplicating a row"
    )

    by_vpc: dict[str, list[str]] = {}
    for inst in flat:
        assert "VpcId" in inst, (
            f"instance {inst['InstanceId']!r} carries no VpcId, so it cannot be grouped at all"
        )
        by_vpc.setdefault(inst["VpcId"], []).append(inst["InstanceId"])

    assert set(by_vpc) == {shared_vpc, default_vpc}, (
        f"the instances group into VPCs {sorted(by_vpc)!r}, expected exactly the purpose-built "
        f"{shared_vpc!r} and the region default {default_vpc!r}"
    )

    # The connectivity set is the non-default class.
    connectivity_set = sorted(
        iid for vpc_id, ids in by_vpc.items() if vpc_id != default_vpc for iid in ids
    )
    assert connectivity_set == shared_ids, (
        f"the derived connectivity set is {connectivity_set!r}, expected the two instances sharing "
        f"{shared_vpc!r}: {shared_ids!r}"
    )

    # And the default-VPC instance is excluded — the half that fails if IsDefault is wrong.
    excluded = sorted(by_vpc[default_vpc])
    assert excluded == [lone_id], (
        f"the excluded (shared network VPC) class is {excluded!r}, expected exactly [{lone_id!r}]"
    )
    assert lone_id not in connectivity_set, (
        f"the shared network VPC instance {lone_id!r} appears in the connectivity set "
        f"{connectivity_set!r} — it shares a VPC with neither of the others"
    )

    # The two members really are mutually adjacent: same VPC AND same subnet CIDR block, so the
    # grouping is not an artifact of both being reported with an empty VpcId.
    assert {i["SubnetId"] for i in flat if i["InstanceId"] in shared_ids} == {shared_subnet}, (
        f"the connectivity-set members report subnets "
        f"{ {i['InstanceId']: i.get('SubnetId') for i in flat if i['InstanceId'] in shared_ids} !r}, "
        f"expected both in {shared_subnet!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
