"""memory-mib-desired-capacity-launches-instances-summing-to-the-mebibytes-asked."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memory-mib-desired-capacity-launches-instances-summing-to-the-mebibytes-asked"
GROUP = "capacity-management"
SERVICES = ["autoscaling"]

# Both candidates carry 2 vCPUs and 512 MiB; the size that counts is still read from EC2.
_CANDIDATES = ["t3.nano", "t3a.nano"]
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ASKED_MIB = 1024


def _until(ctx, read, ok, what, *, cap_s=900.0, gap_s=2.0):
    """Repeat ``read`` until ``ok`` accepts it and return it; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    end = time.monotonic() + budget
    got = read()
    while not ok(got):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still unmet after {budget:.0f}s, last read {got!r}")
        time.sleep(gap_s)
        got = read()
    return got


def _ignoring(undo, *codes):
    """A cleanup that treats only ``codes`` (not-found) as already deleted."""
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _drop_when_free(fn, what):
    """Delete a network resource, waiting with backoff while released ENIs still hold it."""
    wait = 2.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation":
                raise
        time.sleep(wait)
        wait = min(wait * 2, 30.0)
    raise AssertionError(f"{what} kept its dependents through 10 delete attempts")


def _placement(ctx, ec2, label):
    """The check's own VPC and subnet in a zone selling a candidate; returns (subnet, sold types)."""
    sold_in = {}
    for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": _CANDIDATES}])["InstanceTypeOfferings"]:
        sold_in.setdefault(o["Location"], set()).add(o["InstanceType"])
    open_zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in sold_in)
    assert open_zones, f"no available zone in {ctx.region} sells any of {_CANDIDATES!r}"
    zone = max(open_zones, key=lambda z: (len(sold_in[z]), z))
    marks = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]
    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _drop_when_free(lambda: ec2.delete_vpc(VpcId=v), "the VPC"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.4.0/24", AvailabilityZone=zone,
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet: _drop_when_free(
        lambda: ec2.delete_subnet(SubnetId=s), "the subnet"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned {subnet!r}"
    return subnet, sorted(sold_in[zone])


def _describe(asg, name):
    hit = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return hit[0] if hit else None


def _force_remove(ctx, asg, name):
    """Force-delete the group and read until it is no longer described."""
    if _describe(asg, name) is None:
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _until(ctx, lambda: _describe(asg, name), lambda g: g is None,
           f"group {name} gone after a forced delete", cap_s=600.0)


@tags("axis:happy-path", "cap:c4", "cap:c5", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With DesiredCapacityType memory-mib, DesiredCapacity 1024 is a memory budget: the group
    launches the instances whose EC2 memory sizes add up to 1024 MiB, two 512 MiB instances.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/create-mixed-instances-group-attribute-based-instance-type-selection.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-memmib-")
    subnet, sold = _placement(ctx, ec2, label)

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_AMI_PARAM} resolved to {image!r}, not an image id"
    marks = [{"Key": "sim2real", "Value": CHECK}]
    template = ec2.create_launch_template(
        LaunchTemplateName=label,
        LaunchTemplateData={
            "ImageId": image,
            "TagSpecifications": [{"ResourceType": "instance", "Tags": marks},
                                  {"ResourceType": "volume", "Tags": marks}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_ignoring(lambda t=template: ec2.delete_launch_template(LaunchTemplateId=t),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template), (
        f"CreateLaunchTemplate returned LaunchTemplateId {template!r}")

    asg.create_auto_scaling_group(
        AutoScalingGroupName=label,
        MinSize=0,
        MaxSize=2 * _ASKED_MIB,
        DesiredCapacity=_ASKED_MIB,
        DesiredCapacityType="memory-mib",
        VPCZoneIdentifier=subnet,
        MixedInstancesPolicy={
            "LaunchTemplate": {
                "LaunchTemplateSpecification": {"LaunchTemplateId": template,
                                                "Version": "$Latest"},
                "Overrides": [{"InstanceRequirements": {
                    "VCpuCount": {"Min": 2, "Max": 2},
                    "MemoryMiB": {"Min": 512, "Max": 512},
                    "BurstablePerformance": "included",
                    "AllowedInstanceTypes": sold,
                }}],
            },
            "InstancesDistribution": {"OnDemandBaseCapacity": 0,
                                      "OnDemandPercentageAboveBaseCapacity": 100},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}],
    )
    ctx.on_cleanup(lambda n=label: _force_remove(ctx, asg, n))

    group = _until(ctx, lambda: _describe(asg, label), lambda g: g is not None,
                   f"group {label} described after its create", cap_s=120.0)
    assert group.get("DesiredCapacityType") == "memory-mib", (
        f"DesiredCapacityType read back {group.get('DesiredCapacityType')!r}, expected 'memory-mib'")
    assert group["DesiredCapacity"] == _ASKED_MIB, (
        f"DesiredCapacity read back {group['DesiredCapacity']!r}, expected {_ASKED_MIB}")

    sizes: dict[str, int] = {}

    def _mib(itype):
        if itype not in sizes:
            info = ec2.describe_instance_types(InstanceTypes=[itype])["InstanceTypes"][0]
            sizes[itype] = info["MemoryInfo"]["SizeInMiB"]
        return sizes[itype]

    def _fleet():
        g = _describe(asg, label)
        return {i["InstanceId"]: i["InstanceType"] for i in (g["Instances"] if g else [])}

    fleet = _until(ctx, _fleet,
                   lambda f: bool(f) and sum(_mib(t) for t in f.values()) >= _ASKED_MIB,
                   f"the group's instances reach {_ASKED_MIB} MiB of memory")
    # Three more reads one apart: the fleet has settled, not passed through on its way up.
    for read in range(3):
        time.sleep(2)
        again = _fleet()
        assert again == fleet, f"read {read + 1}: fleet {again!r}, expected the settled {fleet!r}"

    for iid, itype in fleet.items():
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"the group lists member InstanceId {iid!r}"
        assert itype in sold, f"{iid} launched as {itype!r}, outside the allowed types {sold!r}"
        assert _mib(itype) == 512, f"{iid} ({itype}) has {_mib(itype)} MiB, the floor was 512"
    total = sum(_mib(t) for t in fleet.values())
    assert total == _ASKED_MIB, f"the fleet {fleet!r} holds {total} MiB, expected {_ASKED_MIB}"
    assert len(fleet) == _ASKED_MIB // 512, (
        f"{_ASKED_MIB} MiB of 512 MiB instances is {_ASKED_MIB // 512}, the group has {len(fleet)}")

    def _states():
        found = ec2.describe_instances(InstanceIds=sorted(fleet))["Reservations"]
        return {i["InstanceId"]: i["State"]["Name"] for r in found for i in r["Instances"]}

    states = _until(ctx, _states,
                    lambda s: len(s) == len(fleet) and set(s.values()) == {"running"},
                    "EC2 reports every instance of the group running")
    assert set(states) == set(fleet), f"EC2 describes {sorted(states)!r}, the group {sorted(fleet)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
