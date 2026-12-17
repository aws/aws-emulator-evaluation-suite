"""ena-queue-sum-above-m8a-12xlarge-card-pool-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-sum-above-m8a-12xlarge-card-pool-rejected"
GROUP = "ena-queue-limits"
SERVICES = ["ec2"]

# large-instance: the per-type ENA queue limits under test exist only on this size; one
# instance runs for the minutes the reads take and is terminated in cleanup
_TYPE = "m8a.12xlarge"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_PER_INTERFACE_MAX = 64
_CARD_POOL = 192
_INTERFACES_AT_POOL = 3
_GONE = ("InvalidGroup.NotFound",)


def _refused(ec2, ctx, request):
    """The (code, message) a launch is refused with; an accepted launch is terminated and fails."""
    try:
        made = ec2.run_instances(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ids = [i["InstanceId"] for i in made["Instances"]]
    ctx.on_cleanup(lambda ids=ids: _terminate(ec2, ids))
    raise AssertionError(f"a launch past the ENA queue limit was accepted: {len(ids)} instance(s)")


def _terminate(ec2, ids):
    """Terminate and wait until every instance reads terminated, so its interfaces are released."""
    ec2.terminate_instances(InstanceIds=ids)
    deadline = time.monotonic() + 420
    while True:
        states = {
            i["InstanceId"]: i["State"]["Name"]
            for r in ec2.describe_instances(InstanceIds=ids)["Reservations"]
            for i in r["Instances"]
        }
        if states and all(s == "terminated" for s in states.values()):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances not terminated in time: {sorted(states.values())!r}")
        time.sleep(2)


def _delete_group(ec2, group_id):
    """Delete the group, waiting out the dependency a just-released interface leaves behind."""
    delay = 2.0
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in _GONE:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _interfaces(count, queues, subnet, group):
    return [
        {"DeviceIndex": i, "SubnetId": subnet, "Groups": [group], "EnaQueueCount": q}
        for i, q in zip(range(count), queues)
    ]


def _tagged(kind, value):
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": value}]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """On m8a.12xlarge an interface takes at most 64 ENA queues and card 0 pools 192: three
    interfaces of 64 launch and read back; 128 on one, or a fourth interface of 64, is
    refused with InvalidParameterValue.
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    zones = [z for z in net.availability_zones if z in offered and z in up]
    assert zones, f"no available zone of the network offers {_TYPE}: offered {sorted(offered)!r}"

    name = ctx.unique_name("sim2real-enaq-")
    group = ec2.create_security_group(
        GroupName=name,
        Description="sim2real ENA queue limit check, no inbound rules",
        VpcId=net.vpc_id,
        TagSpecifications=[_tagged("security-group", name)],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, group))

    def request(subnet, queues, marker):
        return {
            "ImageId": ami,
            "InstanceType": _TYPE,
            "MinCount": 1,
            "MaxCount": 1,
            "NetworkInterfaces": _interfaces(len(queues), queues, subnet, group),
            "TagSpecifications": [
                _tagged(k, marker) for k in ("instance", "volume", "network-interface")
            ],
        }

    at_limit = [_PER_INTERFACE_MAX] * _INTERFACES_AT_POOL
    instance = subnet = None
    for zone in zones:
        subnet = net.subnets[zone]
        try:
            made = ec2.run_instances(**request(subnet, at_limit, name))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
            continue
        instance = made["Instances"][0]["InstanceId"]
        ctx.on_cleanup(lambda iid=instance: _terminate(ec2, [iid]))
        break
    assert instance, f"no zone had capacity for {_TYPE} among {zones!r}"

    deadline = time.monotonic() + 120
    while True:
        try:
            found = ec2.describe_instances(InstanceIds=[instance])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            found = []
        enis = [n for r in found for i in r["Instances"] for n in i.get("NetworkInterfaces", [])]
        shown = [n for n in enis if "EnaQueueCount" in n["Attachment"]]
        if len(enis) == _INTERFACES_AT_POOL and len(shown) == len(enis):
            break
        assert time.monotonic() < deadline, (
            f"{len(shown)} of {len(enis)} interface(s) showed a queue count, "
            f"expected {_INTERFACES_AT_POOL}"
        )
        time.sleep(2)
    by_index = sorted(enis, key=lambda n: n["Attachment"]["DeviceIndex"])
    counts = [n["Attachment"]["EnaQueueCount"] for n in by_index]
    assert counts == at_limit, f"interface queue counts read back as {counts!r}, sent {at_limit!r}"
    total = sum(counts)
    assert total == _CARD_POOL, f"card 0 holds {total!r} queues, its pool is {_CARD_POOL}"

    def marked():
        return [
            i["InstanceId"]
            for page in ec2.get_paginator("describe_instances").paginate(
                Filters=[{"Name": "tag:sim2real", "Values": [name]}]
            )
            for r in page["Reservations"]
            for i in r["Instances"]
        ]

    deadline = time.monotonic() + 120
    while marked() != [instance]:
        assert time.monotonic() < deadline, "the tag filter never found the launched instance"
        time.sleep(2)

    over = _PER_INTERFACE_MAX * 2
    got = _refused(ec2, ctx, request(subnet, [over] + at_limit[1:], name))
    assert got == (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed value "
        f"of {_PER_INTERFACE_MAX}",
    ), f"{over} queues on one interface of {_TYPE} answered {got!r}"

    pool_over = [_PER_INTERFACE_MAX] * (_INTERFACES_AT_POOL + 1)
    got = _refused(ec2, ctx, request(subnet, pool_over, name))
    assert got == (
        "InvalidParameterValue",
        "The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum "
        f"allowed value of {_CARD_POOL}",
    ), f"{len(pool_over)} interfaces of {_PER_INTERFACE_MAX} queues on {_TYPE} answered {got!r}"
    left = marked()
    assert left == [instance], (
        f"after the refusals the filter read {len(left)} instance(s), not only the launched one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
