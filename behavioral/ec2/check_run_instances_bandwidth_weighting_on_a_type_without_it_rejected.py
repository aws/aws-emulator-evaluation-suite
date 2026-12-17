"""run-instances-bandwidth-weighting-on-a-type-without-it-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-bandwidth-weighting-on-a-type-without-it-rejected"
GROUP = "instance-network-performance"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_VPC_CIDR = "10.93.0.0/24"
_SUBNET_CIDR = "10.93.0.0/26"


def _teardown(undo, *not_found: str):
    """Run ``undo``; a failed delete raises unless the code says the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labels(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                           {"Key": "sim2real", "Value": CHECK}]}


def _poll(read, done, what: str, budget_s: float):
    """Read every 2 s until ``done`` holds; raise naming the last read on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _x86_al2023(ec2) -> str:
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.*-x86_64"]},
        {"Name": "state", "Values": ["available"]},
    ])["Images"]
    assert images, "Amazon published no available x86_64 Amazon Linux 2023 image in the region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _instance_state(ec2, instance_id: str) -> str:
    try:
        rows = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "unreadable"
        raise
    return rows[0]["Instances"][0]["State"]["Name"] if rows else "unreadable"


def _terminate(ec2, instance_id: str) -> None:
    _poll(lambda: _instance_state(ec2, instance_id), lambda s: s != "unreadable",
          "launched instance readable", 120)
    ec2.terminate_instances(InstanceIds=[instance_id])
    _poll(lambda: _instance_state(ec2, instance_id), lambda s: s == "terminated",
          "instance terminated", 600)


def _launch_refusal(ctx, ec2, **request) -> tuple[str, str]:
    """``(code, message)`` RunInstances answers; an accepted launch is torn down, then raises."""
    try:
        result = ec2.run_instances(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    for inst in result["Instances"]:
        ctx.on_cleanup(lambda i=inst["InstanceId"]: _terminate(ec2, i))
    raise AssertionError(
        f"RunInstances was expected to be refused but launched {len(result['Instances'])} instance(s)")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances refuses a BandwidthWeighting on an instance type that offers no bandwidth
    weighting and launches nothing, while the same request asking for the default is valid.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-bandwidth-weighting.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-bwrefuse-")

    kinds = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"]
    weightings = kinds[0]["NetworkInfo"].get("BandwidthWeightings", [])
    assert not weightings, f"{_TYPE} lists bandwidth weightings {weightings!r}"

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available Availability Zone offers {_TYPE}; offered in {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                            TagSpecifications=[_labels("vpc", name)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
                                  TagSpecifications=[_labels("subnet", name)])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    request = {
        "ImageId": _x86_al2023(ec2), "InstanceType": _TYPE, "SubnetId": subnet_id,
        "MinCount": 1, "MaxCount": 1,
        "TagSpecifications": [_labels("instance", name), _labels("volume", name)],
    }

    asked = "vpc-1"
    got = _launch_refusal(ctx, ec2, NetworkPerformanceOptions={"BandwidthWeighting": asked},
                          **request)
    assert got == ("Unsupported", f'Specifying "{asked}" for this instance type is not supported. '
                   "Either use a different bandwidth weighting or choose a different instance "
                   "type."), f"a {asked!r} weighting on {_TYPE} was answered {got!r}"

    in_subnet = ec2.describe_instances(Filters=[
        {"Name": "subnet-id", "Values": [subnet_id]}])["Reservations"]
    assert in_subnet == [], f"the refused request left {len(in_subnet)} reservation(s) in the subnet"

    control = _launch_refusal(ctx, ec2, NetworkPerformanceOptions={"BandwidthWeighting": "default"},
                              DryRun=True, **request)
    assert control == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"the same request with the default weighting was answered {control!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
