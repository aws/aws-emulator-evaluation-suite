"""run-instances-regional-client-token-replay-after-terminate-returns-the-terminated-instance."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-regional-client-token-replay-after-terminate-returns-the-terminated-instance"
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


def _zone(ec2) -> str:
    """An available zone that offers the instance type."""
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
    assert zones, f"no available zone offers {_ITYPE}"
    return zones[0]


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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying a RunInstances client token after its instance terminated launches nothing: AWS
    answers with the original instance, now reported terminated, and a fresh token still launches.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-rgterm-")
    image_id = _al2023_image(ec2)
    zone = _zone(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"vpc id {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.4.0/24", AvailabilityZone=zone, TagSpecifications=_tags("subnet", name)
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet_id: _delete_subnet(ec2, s, max(30.0, min(300.0, _left(ctx) - 30))))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id {subnet_id!r}"

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": image_id,
            "InstanceType": _ITYPE,
            "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet_id, "DeleteOnTermination": True}],
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]},
                {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
            ],
        },
        TagSpecifications=_tags("launch-template", name),
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda t=template_id: ec2.delete_launch_template(LaunchTemplateId=t),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), f"launch template id {template_id!r}"

    token = ctx.unique_name("rgterm-")
    fresh = ctx.unique_name("rgterm-fresh-")
    for tok in (fresh, token):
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
    ids = [i["InstanceId"] for i in first["Instances"]]
    assert len(ids) == 1 and re.fullmatch(r"i-[0-9a-f]{8,17}", ids[0]), f"the launch returned {ids!r}"
    original = ids[0]
    assert re.fullmatch(r"r-[0-9a-f]{8,17}", first["ReservationId"]), f"reservation id {first['ReservationId']!r}"

    ec2.terminate_instances(InstanceIds=[original])
    _wait_for(
        lambda: _under_token(ec2, token).get(original, (None, "unlisted"))[1],
        lambda st: st == "terminated",
        "the launched instance reaching terminated",
        max(60.0, min(600.0, _left(ctx) - 400)),
    )

    replay = launch(token)
    got = [(i["InstanceId"], i["State"]["Name"]) for i in replay["Instances"]]
    assert got == [(original, "terminated")], (
        f"replaying the token after termination answered {got!r}; expected the original instance, terminated"
    )
    assert replay["ReservationId"] == first["ReservationId"], (
        "the replay after termination answered a reservation other than the original launch's"
    )
    listed = _under_token(ec2, token)
    assert set(listed) == {original} and listed[original][1] == "terminated", (
        f"instances under the replayed token: {listed!r}; expected only the terminated original"
    )

    other = launch(fresh)
    other_ids = [i["InstanceId"] for i in other["Instances"]]
    assert len(other_ids) == 1 and other_ids[0] != original, (
        f"a fresh token under the same request returned {other_ids!r}, expected one new instance"
    )
    seen = _wait_for(
        lambda: _under_token(ec2, fresh),
        lambda m: other_ids[0] in m,
        "the instance launched under the fresh token listed",
        max(30.0, min(180.0, _left(ctx) - 300)),
    )
    assert set(seen) == {other_ids[0]} and seen[other_ids[0]][0] == subnet_id, (
        f"instances under the fresh token: {seen!r}; expected one, in the template's subnet"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
