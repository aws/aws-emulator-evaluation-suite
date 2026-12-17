"""m8i-flex-12xlarge-launch-ena-queue-count-above-thirty-two-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8i-flex-12xlarge-launch-ena-queue-count-above-thirty-two-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the per-interface ENA queue maximum under test is this size's own value
_FLEX = "m8i-flex.12xlarge"
_QUEUE_CAP = 32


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


def _refused(call) -> tuple[str, str]:
    """``call``'s refusal as (code, message); a call that succeeds raises with its response."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call was expected to be refused and returned {answer!r}")


def _marks(resource_type: str, marker: str) -> dict:
    return {"ResourceType": resource_type, "Tags": [{"Key": "sim2real", "Value": marker}]}


def _pick_zone(ec2) -> str:
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_FLEX]}]):
        offered |= {o["Location"] for o in page["InstanceTypeOfferings"]}
    open_zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    both = sorted(set(open_zones) & offered)
    assert both, f"{_FLEX} is offered in no available zone here: {sorted(offered)!r}"
    return both[0]


def _x86_image(ec2) -> str:
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert imgs, "no Amazon Linux 2023 x86_64 image is published here"
    imgs.sort(key=lambda i: i["CreationDate"])
    return imgs[-1]["ImageId"]


def _rows(ec2, **kwargs) -> list[dict]:
    """DescribeInstances rows, empty while a fresh id is not yet readable."""
    try:
        pages = list(ec2.get_paginator("describe_instances").paginate(**kwargs))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return []
        raise
    return [i for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _gone(ec2, instance_id: str) -> None:
    """Terminate, then poll until terminated so the subnet frees its interface."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    limit = time.monotonic() + 420.0
    while True:
        rows = _rows(ec2, InstanceIds=[instance_id])
        if rows and rows[0]["State"]["Name"] == "terminated":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"still {[r['State']['Name'] for r in rows]!r} after 420s")
        time.sleep(2)


def _primary_queues(ec2, instance_id: str):
    """EnaQueueCount on device 0's attachment, polled until the instance reports it."""
    limit = time.monotonic() + 120.0
    while True:
        for inst in _rows(ec2, InstanceIds=[instance_id]):
            for nic in inst.get("NetworkInterfaces", []):
                att = nic.get("Attachment", {})
                if att.get("DeviceIndex") == 0 and "EnaQueueCount" in att:
                    return att["EnaQueueCount"]
        if time.monotonic() > limit:
            raise AssertionError("device 0 reported no EnaQueueCount within 120s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """RunInstances refuses 33 ENA queues on an m8i-flex.12xlarge interface, launching nothing,
    and launches one whose primary interface then reports the 32-queue maximum.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-flexena-")

    card = ec2.describe_instance_types(
        InstanceTypes=[_FLEX])["InstanceTypes"][0]["NetworkInfo"]["NetworkCards"][0]
    assert card["MaximumEnaQueueCountPerInterface"] == _QUEUE_CAP, (
        f"{_FLEX} lists {card['MaximumEnaQueueCountPerInterface']!r} queues per interface, "
        f"expected {_QUEUE_CAP}"
    )
    zone = _pick_zone(ec2)
    ami = _x86_image(ec2)

    net = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=[_marks("vpc", marker)])
    vpc_id = net["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    sub = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.64.8.0/24", AvailabilityZone=zone,
                            TagSpecifications=[_marks("subnet", marker)])
    subnet_id = sub["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    def start(queue_count: int):
        return ec2.run_instances(
            ImageId=ami, InstanceType=_FLEX, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                                "EnaQueueCount": queue_count, "DeleteOnTermination": True}],
            TagSpecifications=[_marks("instance", marker), _marks("volume", marker),
                               _marks("network-interface", marker)],
        )

    beyond = _QUEUE_CAP + 1
    got = _refused(lambda: start(beyond))
    want = (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_QUEUE_CAP}",
    )
    assert got == want, f"EnaQueueCount {beyond} on {_FLEX}: {got!r}, expected {want!r}"

    accepted = start(_QUEUE_CAP)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda iid=accepted: _gone(ec2, iid), "InvalidInstanceID.NotFound"))
    reported = _primary_queues(ec2, accepted)
    assert reported == _QUEUE_CAP, f"the {_QUEUE_CAP}-queue launch reports {reported!r} queues"

    limit = time.monotonic() + 120.0
    while True:
        mine = {i["InstanceId"] for i in _rows(ec2, Filters=[{"Name": "tag:sim2real",
                                                              "Values": [marker]}])}
        if accepted in mine or time.monotonic() > limit:
            break
        time.sleep(2)
    assert mine == {accepted}, (
        f"{len(mine)} instance(s) carry this check's marker; only the accepted launch should"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
