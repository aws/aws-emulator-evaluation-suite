"""describe-instances-cpu-options-reports-type-default-and-requested-core-layout."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instances-cpu-options-reports-type-default-and-requested-core-layout"
GROUP = "instance-configuration"
SERVICES = ["ec2"]

_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_KIND = "t3.micro"


def _labels(resource: str, label: str) -> list:
    return [{"ResourceType": resource,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}]


def _until(ctx, probe, what: str, wanted_s: float = 420.0):
    """Poll ``probe`` until it returns a truthy value; raise naming ``what`` on timeout."""
    left = None if ctx is None else ctx.time_left()
    end = time.monotonic() + (wanted_s if left is None else max(5.0, min(wanted_s, left - 120.0)))
    last = None
    while True:
        last = probe()
        if last:
            return last
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2.0)


def _instances(ec2, ids) -> dict:
    try:
        pages = ec2.get_paginator("describe_instances").paginate(InstanceIds=list(ids))
        return {i["InstanceId"]: i
                for page in pages for r in page["Reservations"] for i in r["Instances"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return {}
        raise


def _all_in(ec2, ids, state: str):
    found = _instances(ec2, ids)
    if len(found) == len(ids) and all(i["State"]["Name"] == state for i in found.values()):
        return found
    return None


def _zone_for(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_KIND]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_KIND}; offerings were {sorted(offered)!r}"
    return zones[0]


def _ignore_missing(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _delete_network(fn, missing: str) -> None:
    """Delete a subnet or VPC, backing off while a terminated instance's interface lets go."""
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == missing:
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _terminate(ec2, instance_id: str) -> None:
    _ignore_missing(lambda: ec2.terminate_instances(InstanceIds=[instance_id]),
                    "InvalidInstanceID.NotFound")
    # Cleanup has its own clock, so the wait does not borrow the check's remaining budget.
    _until(None, lambda: _all_in(ec2, [instance_id], "terminated"),
           f"{instance_id} to terminate", wanted_s=360.0)


def _launch(ctx, ec2, subnet_id: str, label: str, **extra) -> str:
    instance_id = ec2.run_instances(
        ImageId=_IMAGE, InstanceType=_KIND, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_labels("instance", label) + _labels("volume", label), **extra,
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, iid))
    assert instance_id.startswith("i-"), f"RunInstances returned id {instance_id!r}"
    return instance_id


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeInstances CpuOptions reports the type's default cores and threads when none are
    requested, and the requested CoreCount with one thread per core when set at launch.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-cpuopt-")

    vcpu = ec2.describe_instance_types(InstanceTypes=[_KIND])["InstanceTypes"][0]["VCpuInfo"]
    cores, threads = vcpu["DefaultCores"], vcpu["DefaultThreadsPerCore"]
    assert threads > 1 and 1 in vcpu["ValidThreadsPerCore"], (
        f"{_KIND} VCpuInfo {vcpu!r} gives no distinguishable single-thread layout"
    )
    assert cores in vcpu["ValidCores"], f"{_KIND} default cores {cores!r} not in {vcpu!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16",
                            TagSpecifications=_labels("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_network(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                           "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.62.4.0/24",
                                  AvailabilityZone=_zone_for(ec2),
                                  TagSpecifications=_labels("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_network(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                           "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"CreateSubnet returned id {subnet_id!r}"

    plain = _launch(ctx, ec2, subnet_id, label)
    single = _launch(ctx, ec2, subnet_id, label,
                     CpuOptions={"CoreCount": cores, "ThreadsPerCore": 1})

    seen = _until(ctx, lambda: _all_in(ec2, [plain, single], "running"), "both instances running")

    plain_cpu = seen[plain]["CpuOptions"]
    assert (plain_cpu.get("CoreCount"), plain_cpu.get("ThreadsPerCore")) == (cores, threads), (
        f"default instance CpuOptions {plain_cpu!r}, expected CoreCount={cores} "
        f"ThreadsPerCore={threads} from the type's VCpuInfo"
    )
    single_cpu = seen[single]["CpuOptions"]
    assert (single_cpu.get("CoreCount"), single_cpu.get("ThreadsPerCore")) == (cores, 1), (
        f"single-thread instance CpuOptions {single_cpu!r}, expected CoreCount={cores} "
        "ThreadsPerCore=1 as launched"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
