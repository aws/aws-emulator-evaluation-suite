"""m8azn-large-launch-applies-two-ena-queues-and-refuses-four."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8azn-large-launch-applies-two-ena-queues-and-refuses-four"
GROUP = "limits"
SERVICES = ["ec2"]

_TYPE = "m8azn.large"
_CIDR = "10.64.0.0/24"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _gone_ok(undo, *missing: str):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) AWS refuses ``fn`` with; a call that goes through raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _labels(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _wait(read, done, *, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _in_subnet(ec2, subnet: str) -> dict:
    """Instance id -> description for every instance placed in ``subnet``."""
    return {i["InstanceId"]: i
            for page in ec2.get_paginator("describe_instances").paginate(
                Filters=[{"Name": "subnet-id", "Values": [subnet]}])
            for r in page["Reservations"] for i in r["Instances"]}


def _state(ec2, iid: str) -> str:
    try:
        found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        # A fresh id can be unknown to DescribeInstances for a moment after RunInstances.
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "unknown"
        raise
    return found[0]["Instances"][0]["State"]["Name"] if found else "unknown"


def _terminator(ec2, iid: str):
    def undo() -> None:
        ec2.terminate_instances(InstanceIds=[iid])
        _wait(lambda: _state(ec2, iid), lambda s: s == "terminated",
              what=f"termination of the {_TYPE} instance", budget_s=600)
    return _gone_ok(undo, "InvalidInstanceID.NotFound")


def _subnet_remover(ec2, subnet: str):
    def undo() -> None:
        # A terminated instance releases its interface shortly after; wait for it before deleting.
        _wait(lambda: ec2.describe_network_interfaces(
                  Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"],
              lambda enis: not enis, what="release of the subnet's interfaces", budget_s=300)
        ec2.delete_subnet(SubnetId=subnet)
    return _gone_ok(undo, "InvalidSubnetID.NotFound")


def _zone_offering(ec2) -> str:
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}]):
        offered |= {o["Location"] for o in page["InstanceTypeOfferings"]}
    up = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert up, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return up[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An m8azn.large launch asking 4 ENA queues on its interface is refused with
    InvalidParameterValue, while one asking 2, the type's maximum, runs with 2 queues attached.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html"""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enaq-")

    card = {c["NetworkCardIndex"]: c for c in ec2.describe_instance_types(
        InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"]["NetworkCards"]}[0]
    published = (card.get("DefaultEnaQueueCountPerInterface"),
                 card.get("MaximumEnaQueueCountPerInterface"), card.get("MaximumEnaQueueCount"))
    assert published == (2, 2, 8), (
        f"{_TYPE} card 0 publishes (default, per-interface max, pool) {published!r}, want (2, 2, 8)")

    zone = _zone_offering(ec2)
    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=_CIDR, AvailabilityZone=zone,
                               TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_subnet_remover(ec2, subnet))
    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    def launch(queues: int) -> dict:
        reply = ec2.run_instances(
            ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "EnaQueueCount": queues}],
            TagSpecifications=_labels("instance", name) + _labels("volume", name)
            + _labels("network-interface", name))
        for made in reply["Instances"]:
            ctx.on_cleanup(_terminator(ec2, made["InstanceId"]))
        return reply

    refused = _refusal(lambda: launch(4))
    assert refused == ("InvalidParameterValue",
                       "The ENA queue count for an interface on network card 0 exceeds the "
                       "maximum allowed value of 2"), (
        f"launching {_TYPE} with EnaQueueCount=4 answered {refused!r}")

    started = launch(2)["Instances"]
    assert len(started) == 1, f"RunInstances with MaxCount=1 returned {len(started)} instances"
    iid = started[0]["InstanceId"]
    assert iid.startswith("i-") and len(iid) in (10, 19), f"instance id has shape {len(iid)} chars"
    _wait(lambda: _state(ec2, iid), lambda s: s == "running",
          what=f"the {_TYPE} instance reaching running", budget_s=600)

    placed = _in_subnet(ec2, subnet)
    assert sorted(placed) == [iid], (
        f"the subnet holds {len(placed)} instance(s); only the accepted launch should be there")
    nics = placed[iid]["NetworkInterfaces"]
    applied = [(n["Attachment"]["DeviceIndex"], n["Attachment"].get("EnaQueueCount")) for n in nics]
    assert applied == [(0, 2)], f"the running instance's interfaces read (device, queues) {applied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
