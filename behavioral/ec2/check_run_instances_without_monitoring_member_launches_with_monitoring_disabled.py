"""run-instances-without-monitoring-member-launches-with-monitoring-disabled."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-without-monitoring-member-launches-with-monitoring-disabled"
GROUP = "instance-monitoring"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_ID_RE = r"i-[0-9a-f]{8,17}"
_VPC_RE = r"vpc-[0-9a-f]{8,17}"
_SUBNET_RE = r"subnet-[0-9a-f]{8,17}"


def _tag_spec(ctx, kind: str, label: str) -> list:
    return [{"ResourceType": kind, "Tags": [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "Name", "Value": ctx.unique_name(f"sim2real-mon-{label}-")},
    ]}]


def _wait(read, done, *, budget_s: float, what: str):
    """Re-read until ``done(value)``; raise naming the last value when the budget runs out."""
    end = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _zone_for_type(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return zones[0]


def _amazon_linux_image(ec2) -> str:
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]},
    ])["Images"]
    assert images, "Amazon owns no available AL2023 x86_64 image in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _instance(ec2, iid: str):
    try:
        found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0] if found else None


def _end_instances(ec2, ids: list) -> None:
    """Terminate every listed instance, then wait until each one reads terminated."""
    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
    for iid in ids:
        _wait(lambda i=iid: _instance(ec2, i),
              lambda d: d is None or d["State"]["Name"] == "terminated",
              budget_s=300, what=f"termination of {iid}")


def _drop_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting out network interfaces a terminated instance still releases."""
    pause = 2.0
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launch that omits Monitoring gets basic monitoring: RunInstances and DescribeInstances report
    Monitoring.State disabled, while a twin launched with Monitoring.Enabled reaches enabled.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/manage-detailed-monitoring.html
    """
    ec2 = ctx.client("ec2")
    zone = _zone_for_type(ec2)
    image = _amazon_linux_image(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16",
                            TagSpecifications=_tag_spec(ctx, "vpc", "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(_VPC_RE, vpc_id), f"CreateVpc answered VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.61.4.0/24", AvailabilityZone=zone,
                                  TagSpecifications=_tag_spec(ctx, "subnet", "sn"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ec2, subnet_id))
    assert re.fullmatch(_SUBNET_RE, subnet_id), f"CreateSubnet answered SubnetId {subnet_id!r}"

    launched: list = []

    def _end_launched() -> None:
        if launched:
            _end_instances(ec2, list(launched))

    ctx.on_cleanup(_end_launched)

    def launch(label: str, **extra) -> dict:
        got = ec2.run_instances(ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
                                SubnetId=subnet_id,
                                TagSpecifications=_tag_spec(ctx, "instance", label), **extra)
        inst = got["Instances"][0]
        launched.append(inst["InstanceId"])
        assert re.fullmatch(_ID_RE, inst["InstanceId"]), f"instance id shape {inst['InstanceId']!r}"
        return inst

    plain = launch("plain")
    plain_id = plain["InstanceId"]
    assert plain["Monitoring"] == {"State": "disabled"}, (
        f"RunInstances without Monitoring answered Monitoring {plain.get('Monitoring')!r}, "
        "expected {'State': 'disabled'}")

    detailed = launch("detailed", Monitoring={"Enabled": True})
    detailed_id = detailed["InstanceId"]
    assert detailed["Monitoring"]["State"] in ("pending", "enabled"), (
        f"RunInstances with Monitoring.Enabled answered {detailed['Monitoring']!r}")

    twin = _wait(lambda: _instance(ec2, detailed_id),
                 lambda d: d is not None and d["Monitoring"]["State"] == "enabled",
                 budget_s=300, what="detailed monitoring enabled on the twin")
    assert twin["Monitoring"] == {"State": "enabled"}, f"twin monitoring {twin['Monitoring']!r}"

    seen = _wait(lambda: _instance(ec2, plain_id), lambda d: d is not None,
                 budget_s=120, what="the plain instance in DescribeInstances")
    states = [seen["Monitoring"]["State"]]
    for _ in range(2):
        states.append(_instance(ec2, plain_id)["Monitoring"]["State"])
    assert states == ["disabled", "disabled", "disabled"], (
        f"DescribeInstances monitoring of the launch without Monitoring read {states!r}, "
        "expected disabled on every read")

    def by_filter() -> dict:
        return {i["InstanceId"]: i["Monitoring"]["State"]
                for page in ec2.get_paginator("describe_instances").paginate(
                    Filters=[{"Name": "monitoring-state", "Values": ["disabled"]},
                             {"Name": "subnet-id", "Values": [subnet_id]}])
                for r in page["Reservations"] for i in r["Instances"]}

    listed = _wait(by_filter, lambda m: plain_id in m, budget_s=120,
                   what="the plain launch under the monitoring-state=disabled filter")
    assert listed == {plain_id: "disabled"}, (
        f"monitoring-state=disabled in the check's subnet matched {listed!r}, expected only the plain launch")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
