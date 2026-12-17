"""ena-queue-count-over-four-or-not-a-power-of-two-rejected-while-four-per-interface-launches."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-over-four-or-not-a-power-of-two-rejected-while-four-per-interface-launches"
GROUP = "ena-queue-limits"
SERVICES = ["ec2"]

#: Configurable ENA queues with a ceiling of 4 per interface and four interfaces of 4 each, 16.
_TYPE = "m8id.xlarge"
_CEILING = 4
_INTERFACES = 4


def _refused(call, keep):
    """Return the (code, message) ``call`` is refused with; hand an accepted answer to ``keep`` and fail."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    keep(out)
    raise AssertionError(f"expected a refusal, but the launch went through: {out!r}")


def _cap(ctx, seconds):
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 10.0))


def _instance(ec2, instance_id):
    """The instance record, or None while DescribeInstances does not know the id yet."""
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return next((i for r in reservations for i in r["Instances"]), None)


def _end_instance(ctx, ec2, instance_id):
    """Terminate one instance and poll until it reads terminated or is no longer known."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    stop_at = time.monotonic() + _cap(ctx, 600.0)
    while True:
        rec = _instance(ec2, instance_id)
        if rec is None or rec["State"]["Name"] == "terminated":
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"instance still {rec['State']['Name']!r} after its terminate")
        time.sleep(2)


def _image(ec2):
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert found, "Amazon publishes no Amazon Linux 2023 x86_64 image in this region"
    return sorted(found, key=lambda i: i["CreationDate"])[-1]["ImageId"]


def _subnet_for_type(ec2, net):
    zones = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = [z for z in net.availability_zones if z in zones]
    assert usable, f"{_TYPE} is offered in none of the network's zones; it is in {sorted(zones)!r}"
    return [net.subnets[z] for z in usable]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An ENA queue count above the type's per-interface ceiling, or one that is not a power of
    two, is refused at launch and starts nothing; the ceiling on every interface launches.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = _subnet_for_type(ec2, net)
    image = _image(ec2)
    scenario = ctx.unique_name("sim2real-enaq4-")

    def run_with(queues, case, subnet=subnets[0]):
        interfaces = [
            {"DeviceIndex": n, "SubnetId": subnet, "Groups": [net.security_group_id],
             "EnaQueueCount": q}
            for n, q in enumerate(queues)
        ]
        tags_ = [{"Key": "sim2real", "Value": f"{scenario}-{case}"}]
        return ec2.run_instances(
            ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=interfaces,
            TagSpecifications=[{"ResourceType": kind, "Tags": tags_}
                               for kind in ("instance", "network-interface", "volume")],
        )

    def keep(out):
        for inst in out["Instances"]:
            ctx.on_cleanup(lambda iid=inst["InstanceId"]: _end_instance(ctx, ec2, iid))

    above = _refused(lambda: run_with([_CEILING + 1], "above"), keep)
    assert above == (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed value of {_CEILING}",
    ), f"{_CEILING + 1} queues on one interface answered {above!r}"

    # Three sits under the ceiling, so only the power-of-two rule can refuse it.
    three = _refused(lambda: run_with([_CEILING - 1], "three"), keep)
    assert three == (
        "InvalidParameterValue", "The ENA queue count specified must be a power of 2",
    ), f"{_CEILING - 1} queues on one interface answered {three!r}"

    for case in ("above", "three"):
        leaked = sum(
            len(r["Instances"])
            for page in ec2.get_paginator("describe_instances").paginate(
                Filters=[{"Name": "tag:sim2real", "Values": [f"{scenario}-{case}"]}])
            for r in page["Reservations"]
        )
        assert leaked == 0, f"the refused '{case}' launch left {leaked} instance(s) behind"

    wanted = [_CEILING] * _INTERFACES
    out = None
    # A zone short of this type's capacity says so; the next offering zone is tried instead.
    for subnet in subnets:
        try:
            out = run_with(wanted, "ceiling", subnet)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
    assert out is not None, f"no offering zone had {_TYPE} capacity for the launch"
    iid = out["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda iid=iid: _end_instance(ctx, ec2, iid))
    assert iid.startswith("i-") and len(out["Instances"]) == 1, (
        f"the launch answered {len(out['Instances'])} instance(s), first id {iid!r}"
    )

    stop_at = time.monotonic() + _cap(ctx, 120.0)
    rec = _instance(ec2, iid)
    while rec is None or len(rec.get("NetworkInterfaces", [])) < _INTERFACES:
        assert time.monotonic() < stop_at, f"the instance never showed {_INTERFACES} interfaces: {rec!r}"
        time.sleep(2)
        rec = _instance(ec2, iid)
    queues = sorted(
        (n["Attachment"]["DeviceIndex"], n["Attachment"].get("EnaQueueCount"))
        for n in rec["NetworkInterfaces"]
    )
    assert queues == list(enumerate(wanted)), (
        f"DescribeInstances lists (device, queues) {queues!r}, expected {list(enumerate(wanted))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
