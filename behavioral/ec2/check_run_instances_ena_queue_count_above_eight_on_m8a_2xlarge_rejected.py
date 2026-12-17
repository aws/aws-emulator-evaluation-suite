"""run-instances-ena-queue-count-above-eight-on-m8a-2xlarge-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-ena-queue-count-above-eight-on-m8a-2xlarge-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_KIND = "m8a.2xlarge"
_MAX_EACH = 8
_CARD_POOL = 32
_SLOTS = 4
_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_MISSING = {"InvalidInstanceID.NotFound", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
            "InvalidVpcID.NotFound"}


def _tagset(kind: str, marker: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                           {"Key": "Name", "Value": marker}]}


def _guarded(delete):
    """Run delete(); only a not-found answer counts as already gone, anything else raises."""
    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _MISSING:
                raise
    return go


def _wait_for(probe, ok, label: str, limit_s: float):
    """Probe until ok(answer), first pause 2 s growing to 10 s; raise with the last answer."""
    stop = time.monotonic() + limit_s
    nap = 2.0
    while True:
        answer = probe()
        if ok(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {limit_s:.0f}s, last {answer!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 10.0)


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 90.0))


def _states(ec2, marker: str) -> list[str]:
    """States of every instance carrying the Name tag ``marker``."""
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:Name", "Values": [marker]}])
    return [i["State"]["Name"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _reap(ec2, ids: list[str], subnet: str) -> None:
    """Terminate ``ids`` and wait until they and their interfaces are gone from ``subnet``."""
    _guarded(lambda: ec2.terminate_instances(InstanceIds=ids))()

    def states() -> list[str]:
        try:
            res = ec2.describe_instances(InstanceIds=ids)["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return ["unlisted"]
            raise
        return [i["State"]["Name"] for r in res for i in r["Instances"]]

    _wait_for(states, lambda s: bool(s) and set(s) == {"terminated"}, f"{ids} terminated", 600.0)
    _wait_for(lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"],
        lambda left: left == [], f"interfaces in {subnet} released", 300.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """m8a.2xlarge launches with four interfaces at 8 ENA queues each, filling its pool of 32,
    while a launch asking 16 for one interface is refused and starts no instance.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")

    info = ec2.describe_instance_types(InstanceTypes=[_KIND])["InstanceTypes"][0]["NetworkInfo"]
    card = info["NetworkCards"][0]
    described = (card["MaximumEnaQueueCountPerInterface"], card["MaximumEnaQueueCount"],
                 card["MaximumNetworkInterfaces"])
    assert described == (_MAX_EACH, _CARD_POOL, _SLOTS), (
        f"{_KIND} card 0 describes (per interface, pool, interfaces) as {described!r}"
    )

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_KIND]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_KIND}; offerings {sorted(offered)!r}"

    marker = ctx.unique_name("sim2real-enaq8-")
    vpc = ec2.create_vpc(CidrBlock="10.142.0.0/16",
                         TagSpecifications=[_tagset("vpc", marker)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_vpc(VpcId=vpc)))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.142.4.0/24", AvailabilityZone=usable[0],
                               TagSpecifications=[_tagset("subnet", marker)])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_subnet(SubnetId=subnet)))
    sg = ec2.create_security_group(
        GroupName=marker, Description="sim2real ena queue launch limit", VpcId=vpc,
        TagSpecifications=[_tagset("security-group", marker)])["GroupId"]
    ctx.on_cleanup(_guarded(lambda: ec2.delete_security_group(GroupId=sg)))

    def launch(queues: list[int], name: str) -> dict:
        return ec2.run_instances(
            ImageId=_AMI, InstanceType=_KIND, MinCount=1, MaxCount=1,
            MetadataOptions={"HttpTokens": "required"},
            NetworkInterfaces=[{"DeviceIndex": i, "SubnetId": subnet, "Groups": [sg],
                                "DeleteOnTermination": True, "EnaQueueCount": q}
                               for i, q in enumerate(queues)],
            TagSpecifications=[_tagset("instance", name), _tagset("volume", name)],
        )

    full = launch([_MAX_EACH] * _SLOTS, marker)
    iid = full["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda i=iid: _reap(ec2, [i], subnet))
    assert iid.startswith("i-"), f"RunInstances answered instance id {iid!r}"
    _wait_for(lambda: _states(ec2, marker), lambda s: s == ["running"], f"{iid} running",
              _cap(ctx, 600.0))

    nics = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0][
        "NetworkInterfaces"]
    layout = sorted((n["Attachment"]["DeviceIndex"], n["Attachment"].get("EnaQueueCount"))
                    for n in nics)
    assert layout == [(i, _MAX_EACH) for i in range(_SLOTS)], (
        f"the instance lists (device, queues) {layout!r}, expected four interfaces at 8"
    )
    assert sum(q for _, q in layout) == _CARD_POOL, f"{layout!r} does not total {_CARD_POOL}"

    over = _MAX_EACH * 2
    refused_marker = ctx.unique_name("sim2real-enaq16-")
    try:
        accepted = launch([over], refused_marker)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        stray = [i["InstanceId"] for i in accepted["Instances"]]
        ctx.on_cleanup(lambda ids=stray: _reap(ec2, ids, subnet))
        raise AssertionError(f"a launch asking {over} queues per interface started {stray!r}")
    want = ("InvalidParameterValue",
            f"The ENA queue count for an interface on network card 0 exceeds the maximum "
            f"allowed value of {_MAX_EACH}")
    assert got == want, f"launching with {over} queues answered {got!r}, expected {want!r}"
    leftover = _states(ec2, refused_marker)
    assert leftover == [], f"the refused launch left instances in states {leftover!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
