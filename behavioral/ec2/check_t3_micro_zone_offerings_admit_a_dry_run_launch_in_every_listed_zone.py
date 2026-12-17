"""t3-micro-zone-offerings-admit-a-dry-run-launch-in-every-listed-zone."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "t3-micro-zone-offerings-admit-a-dry-run-launch-in-every-listed-zone"
GROUP = "placement"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_DRY_RUN_MESSAGE = "Request would have succeeded, but DryRun flag is set."


def _budget_s(ctx, floor_s: float = 30.0, reserve_s: float = 5.0) -> float:
    """Seconds a wait may take: what the runner still allows, never below the floor."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - reserve_s)


def _delete_when_free(ctx, delete, gone_code: str) -> None:
    """Delete a network resource, waiting out DependencyViolation while its users drain."""
    deadline = time.monotonic() + _budget_s(ctx)
    pause = 2.0
    for _ in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"still in use after 10 delete attempts ({gone_code} expected at the end)")


def _offerings(ec2, location_type: str) -> list[dict]:
    """Every offering of the instance type at one location granularity, across all pages."""
    pages = ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType=location_type, Filters=[{"Name": "instance-type", "Values": [_TYPE]}]
    )
    return [o for p in pages for o in p["InstanceTypeOfferings"]]


def _dry_run_refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"a DryRun launch was carried out instead of refused: {result!r}")


def _shaped(value: str, prefix: str) -> str:
    """``value`` when it has the documented ``<prefix>-<17 hex>`` id form; raise otherwise."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{17}}", value), f"{prefix} id has the form {value!r}"
    return value


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                             {"Key": "sim2real", "Value": name}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Zone-level t3.micro offerings agree by zone name and by zone ID, list only available zones,
    and in each listed zone a DryRun launch into an own subnet answers DryRunOperation (412).
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-behav-t3zone-")

    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    zone_id_of = {z["ZoneName"]: z["ZoneId"] for z in zones}
    assert zone_id_of, "DescribeAvailabilityZones listed no available availability-zone"

    by_name = _offerings(ec2, "availability-zone")
    by_id = _offerings(ec2, "availability-zone-id")
    bad = [o for o in by_name if (o["InstanceType"], o["LocationType"])
           != (_TYPE, "availability-zone")]
    assert not bad, f"offerings outside the requested type and location type: {bad!r}"
    offered = sorted(o["Location"] for o in by_name)
    assert offered, f"no availability zone offers {_TYPE!r}"
    assert len(offered) == len(set(offered)), f"a zone is listed twice: {offered!r}"
    unknown = sorted(set(offered) - set(zone_id_of))
    assert not unknown, f"offerings name zones that are not available zones: {unknown!r}"
    ids_offered = sorted(o["Location"] for o in by_id)
    assert ids_offered == sorted(zone_id_of[z] for z in offered), (
        f"offerings by zone ID {ids_offered!r} disagree with offerings by name {offered!r} "
        f"mapped through DescribeAvailabilityZones {zone_id_of!r}"
    )

    vpc_id = ec2.create_vpc(CidrBlock="10.64.0.0/16",
                            TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_when_free(
        ctx, lambda: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")
    image_id = ssm.get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]

    answers = {}
    for n, zone in enumerate(offered, start=1):
        subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.64.{n}.0/24",
                                   AvailabilityZone=zone,
                                   TagSpecifications=_tagged("subnet", name))["Subnet"]
        ctx.on_cleanup(lambda s=subnet["SubnetId"]: _delete_when_free(
            ctx, lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        _shaped(subnet["SubnetId"], "subnet")
        assert (subnet["AvailabilityZone"], subnet["AvailabilityZoneId"]) == (
            zone, zone_id_of[zone]), (
            f"subnet asked for {zone!r} reports {subnet['AvailabilityZone']!r} "
            f"/ {subnet['AvailabilityZoneId']!r}, expected zone ID {zone_id_of[zone]!r}"
        )
        answers[zone] = _dry_run_refusal(lambda s=subnet["SubnetId"]: ec2.run_instances(
            ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=s,
            DryRun=True, TagSpecifications=_tagged("instance", name)))

    expected = {zone: ("DryRunOperation", _DRY_RUN_MESSAGE, 412) for zone in offered}
    assert answers == expected, f"DryRun launches per listed zone answered {answers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
