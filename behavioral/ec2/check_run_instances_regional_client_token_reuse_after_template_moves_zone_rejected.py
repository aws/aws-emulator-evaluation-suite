"""run-instances-regional-client-token-reuse-after-template-moves-zone-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-regional-client-token-reuse-after-template-moves-zone-rejected"
GROUP = "idempotency"
SERVICES = ["ec2"]

_ITYPE = "t3.micro"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, ok, what: str, budget_s: float):
    """Read until ``ok`` holds for the answer; raise naming the last answer when time runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {got!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _left(ctx, default: float = 1200.0) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _al2023_image(ec2) -> str:
    """The newest Amazon-owned Amazon Linux 2023 x86_64 image in this Region."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is listed in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _two_zones(ec2) -> list[str]:
    """Two available zones that offer the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_ITYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert len(zones) >= 2, f"need two available zones offering {_ITYPE}, found {zones!r}"
    return zones[:2]


def _under_token(ec2, token: str) -> dict:
    """Instance id -> (subnet, state) for every instance launched under ``token``."""
    out = {}
    for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "client-token", "Values": [token]}]
    ):
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                out[inst["InstanceId"]] = (inst.get("SubnetId"), inst["State"]["Name"])
    return out


def _terminate_token(ec2, token: str, budget_s: float) -> None:
    """Terminate every instance launched under ``token`` and wait until each reads terminated."""
    ids = [i for i, (_, st) in _under_token(ec2, token).items() if st != "terminated"]
    if ids:
        ec2.terminate_instances(InstanceIds=ids)
    _wait_for(
        lambda: _under_token(ec2, token),
        lambda m: all(st == "terminated" for _, st in m.values()),
        "instances under a client token terminating",
        budget_s,
    )


def _delete_subnet(ec2, subnet_id: str, budget_s: float) -> None:
    """Delete a subnet, waiting out the interfaces of instances that just terminated."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"subnet {subnet_id} still had dependencies after ten deletes")


def _tags(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A RunInstances request naming no subnet or zone completes once per Region: once its template
    moves to another zone's subnet, the same token fails with IdempotentParameterMismatch, no launch.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-rgtok-")
    image_id = _al2023_image(ec2)
    zone_a, zone_b = _two_zones(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"vpc id {vpc_id!r}"
    subnets = {}
    for zone, cidr in ((zone_a, "10.71.1.0/24"), (zone_b, "10.71.2.0/24")):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone, TagSpecifications=_tags("subnet", name)
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_subnet(ec2, s, max(30.0, min(300.0, _left(ctx) - 30))))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), f"subnet id {sid!r}"
        subnets[zone] = sid

    def template_data(zone: str) -> dict:
        return {
            "ImageId": image_id,
            "InstanceType": _ITYPE,
            "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnets[zone], "DeleteOnTermination": True}],
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]},
                {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
            ],
        }

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData=template_data(zone_a),
        TagSpecifications=_tags("launch-template", name),
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda t=template_id: ec2.delete_launch_template(LaunchTemplateId=t),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"launch template id {template_id!r}"

    token = ctx.unique_name("rgtok-")
    other = ctx.unique_name("rgtok-other-")
    for tok in (other, token):
        ctx.on_cleanup(lambda t=tok: _terminate_token(ec2, t, max(30.0, min(600.0, _left(ctx) - 60))))

    def launch(client_token: str) -> dict:
        # A subnet created moments ago can be unknown to RunInstances for a short while.
        pause = 1.0
        for attempt in range(8):
            try:
                return ec2.run_instances(
                    LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
                    MinCount=1, MaxCount=1, ClientToken=client_token,
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        raise AssertionError("RunInstances never answered")

    first = launch(token)
    first_ids = [i["InstanceId"] for i in first["Instances"]]
    assert len(first_ids) == 1 and re.fullmatch(r"i-[0-9a-f]{8,17}", first_ids[0]), (
        f"the first launch returned instances {first_ids!r}"
    )
    first_id = first_ids[0]
    assert re.fullmatch(r"r-[0-9a-f]{8,17}", first["ReservationId"]), f"reservation id {first['ReservationId']!r}"
    assert first["Instances"][0]["SubnetId"] == subnets[zone_a], (
        f"the first instance sits in {first['Instances'][0].get('SubnetId')!r}, not the template's subnet"
    )

    same = launch(token)
    assert [i["InstanceId"] for i in same["Instances"]] == [first_id], (
        f"an identical replay of the token returned {[i['InstanceId'] for i in same['Instances']]!r}"
    )
    assert same["ReservationId"] == first["ReservationId"], (
        "an identical replay answered a reservation other than the first launch's"
    )

    version = ec2.create_launch_template_version(
        LaunchTemplateId=template_id, LaunchTemplateData=template_data(zone_b)
    )["LaunchTemplateVersion"]["VersionNumber"]
    assert version == 2, f"the template version naming the second zone's subnet is {version!r}, expected 2"

    try:
        moved = launch(token)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(
            f"the token was reused after the template moved zones and AWS launched "
            f"{[i['InstanceId'] for i in moved['Instances']]!r}"
        )
    assert got == (
        "IdempotentParameterMismatch",
        "Arguments on this idempotent request are inconsistent with arguments used in previous request(s).",
    ), f"reusing the token after the template moved zones answered {got!r}"

    control = launch(other)
    control_ids = [i["InstanceId"] for i in control["Instances"]]
    assert len(control_ids) == 1 and control_ids[0] != first_id, (
        f"a new token under the same request returned {control_ids!r}, expected one new instance"
    )
    assert control["Instances"][0]["SubnetId"] == subnets[zone_b], (
        "a new token did not follow the template's latest version into the second zone's subnet"
    )

    seen = _wait_for(
        lambda: _under_token(ec2, token),
        lambda m: first_id in m,
        "the first instance listed under its client token",
        max(30.0, min(180.0, _left(ctx) - 300)),
    )
    assert set(seen) == {first_id} and seen[first_id][0] == subnets[zone_a], (
        f"instances under the reused token: {seen!r}; expected only the first, in the first zone"
    )

    restored = ec2.create_launch_template_version(
        LaunchTemplateId=template_id, LaunchTemplateData=template_data(zone_a)
    )["LaunchTemplateVersion"]["VersionNumber"]
    assert restored == 3, f"the template version restoring the first subnet is {restored!r}, expected 3"
    again = launch(token)
    assert [i["InstanceId"] for i in again["Instances"]] == [first_id], (
        "with the template back on the first subnet the token returned "
        f"{[i['InstanceId'] for i in again['Instances']]!r}, not the first instance"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
