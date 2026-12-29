"""run-instances-zone-replay-carrying-the-other-zones-type-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-zone-replay-carrying-the-other-zones-type-rejected"
GROUP = "idempotency"
SERVICES = ["ec2"]

_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_FIRST_TYPE = "t3.nano"
_SECOND_TYPE = "t3.micro"
_NETWORK = "10.142.0.0/16"
_SUBNET_BLOCKS = ("10.142.30.0/24", "10.142.40.0/24")
_MISMATCH = (
    "IdempotentParameterMismatch",
    "Arguments on this idempotent request are inconsistent with arguments used in previous "
    "request(s).",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labels(name: str) -> list[dict]:
    return [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]


def _zones_offering(ec2, *types: str) -> list[str]:
    """Available zones of the Region that offer every one of ``types``, sorted by name."""
    offered = None
    for kind in types:
        pages = ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [kind]}],
        )
        here = {o["Location"] for page in pages for o in page["InstanceTypeOfferings"]}
        offered = here if offered is None else offered & here
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"]
    return sorted(z["ZoneName"] for z in zones if z["ZoneName"] in offered)


def _under_token(ec2, token: str) -> dict[str, dict]:
    """Every instance launched under ``token`` that is not terminated, keyed by id."""
    found: dict[str, dict] = {}
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[
            {"Name": "client-token", "Values": [token]},
            {"Name": "instance-state-name",
             "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
        ]
    )
    for page in pages:
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                found[inst["InstanceId"]] = inst
    return found


def _end_token_instances(ec2, token: str, known: set[str]) -> None:
    """Terminate what the token lists or the check saw launched; wait until each is terminated."""
    ids = sorted(set(_under_token(ec2, token)) | known)
    if not ids:
        return
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + 600.0
    while True:
        states = {
            inst["InstanceId"]: inst["State"]["Name"]
            for r in ec2.describe_instances(InstanceIds=ids)["Reservations"]
            for inst in r["Instances"]
        }
        if all(states.get(i) == "terminated" for i in ids):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances not terminated within 600s: {sorted(states.values())!r}")
        time.sleep(2)


def _until(read, done, what: str, cap_s: float):
    """Poll ``read()`` until ``done`` holds for its answer; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + cap_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {cap_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but it launched {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a client token has launched one type in each of two zones, a replay in the first zone
    carrying the second zone's type is refused as a mismatch, and launches nothing.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-zrep-")
    token = name
    assert len(token) <= 64, f"the client token must fit 64 characters, it has {len(token)}"

    image_id = ssm.get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"the image parameter held {image_id!r}"
    zones = _zones_offering(ec2, _FIRST_TYPE, _SECOND_TYPE)
    assert len(zones) >= 2, f"two available zones must offer both types, found {zones!r}"
    zone_a, zone_b = zones[0], zones[1]

    vpc_id = ec2.create_vpc(
        CidrBlock=_NETWORK,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _labels(name)}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), "the network answered an id not shaped vpc-<hex>"
    subnets = {}
    for zone, block in zip((zone_a, zone_b), _SUBNET_BLOCKS):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=block, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _labels(name)}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), "a subnet answered an id not shaped subnet-<hex>"
        subnets[zone] = sid
    # registered before the first launch, so a refused request that launched anyway is ended too
    seen: set[str] = set()
    ctx.on_cleanup(lambda: _end_token_instances(ec2, token, seen))

    def launch(zone: str, kind: str) -> list[dict]:
        instances = ec2.run_instances(
            ImageId=image_id, InstanceType=kind, MinCount=1, MaxCount=1,
            Placement={"AvailabilityZone": zone}, SubnetId=subnets[zone], ClientToken=token,
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": _labels(name)},
                {"ResourceType": "volume", "Tags": _labels(name)},
            ],
        )["Instances"]
        seen.update(i["InstanceId"] for i in instances)
        return instances

    first = launch(zone_a, _FIRST_TYPE)
    assert len(first) == 1, f"the first launch returned {len(first)} instances"
    id_a = first[0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", id_a), "the first launch answered an id not shaped i-<hex>"
    second = launch(zone_b, _SECOND_TYPE)
    assert len(second) == 1, f"the second-zone launch returned {len(second)} instances"
    id_b = second[0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", id_b), "the second-zone launch answered an id not shaped i-<hex>"
    assert id_b != id_a, "the token reused in the second zone returned the first zone's instance"

    got = _refusal(lambda: launch(zone_a, _SECOND_TYPE))
    assert got == _MISMATCH, (
        f"a first-zone replay carrying {_SECOND_TYPE!r} instead of {_FIRST_TYPE!r} answered {got!r}")

    # the legal neighbour: the first zone's own parameters still replay to its instance
    replay_a = [i["InstanceId"] for i in launch(zone_a, _FIRST_TYPE)]
    assert replay_a == [id_a], (
        f"replaying the first zone's own request returned {len(replay_a)} instance(s), "
        f"same as its own: {replay_a == [id_a]}")

    left = ctx.time_left()
    cap = 300.0 if left is None else max(5.0, min(300.0, left - 240.0))
    launched = _until(lambda: _under_token(ec2, token), lambda found: set(found) == {id_a, id_b},
                      "the client-token filter listing exactly the two launched instances", cap)
    in_first_zone = sorted(
        inst["InstanceType"] for inst in launched.values()
        if inst["Placement"]["AvailabilityZone"] == zone_a
    )
    assert in_first_zone == [_FIRST_TYPE], (
        f"the first zone holds instances of types {in_first_zone!r} under the token")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
