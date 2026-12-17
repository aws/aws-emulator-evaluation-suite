"""ena-queues-m8id-large-secondary-interface-above-2-at-launch-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queues-m8id-large-secondary-interface-above-2-at-launch-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_SIZE = "m8id.large"
_EACH = 2
_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _rejection(op) -> tuple[str, str]:
    """Run ``op`` expecting a ClientError; give back its code and message, or fail on success."""
    try:
        res = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call went through when a refusal was expected: {res!r}")


def _cleanup(op, *absent: str):
    """Wrap a delete so only its resource's not-found codes count as already done."""

    def _call() -> None:
        try:
            op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _call


def _stop_and_wait(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _by_device(ec2, iid: str, want: dict[int, int], budget_s: float = 120.0) -> None:
    """Poll DescribeNetworkInterfaces for the instance until device index -> queues equals ``want``."""
    end = time.monotonic() + budget_s
    while True:
        nics = ec2.describe_network_interfaces(
            Filters=[{"Name": "attachment.instance-id", "Values": [iid]}]
        )["NetworkInterfaces"]
        got = {n["Attachment"]["DeviceIndex"]: n["Attachment"].get("EnaQueueCount") for n in nics}
        if got == want:
            return
        if time.monotonic() > end:
            raise AssertionError(f"interfaces carry {got!r} queues by device, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An m8id.large launch whose secondary interface asks 3 ENA queues is refused at the per-interface
    maximum of 2 and starts nothing; three interfaces at 2 each launch and read back 2 per device.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    tagval = ctx.unique_name("sim2real-enaid-")
    mark = [{"Key": "sim2real", "Value": tagval}]

    vpc = ec2.create_vpc(
        CidrBlock="10.36.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": mark}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    serving = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_SIZE]}],
        )["InstanceTypeOfferings"]
    }
    healthy = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in serving
    )
    assert healthy, f"{_SIZE} is offered in no available zone: {sorted(serving)!r}"

    def subnet_in(index: int) -> str:
        made = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.36.{12 + index}.0/24", AvailabilityZone=healthy[index],
            TagSpecifications=[{"ResourceType": "subnet", "Tags": mark}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _cleanup(lambda m=made: ec2.delete_subnet(SubnetId=m), "InvalidSubnetID.NotFound")
        )
        return made

    image = ctx.client("ssm").get_parameter(Name=_AL2023)["Parameter"]["Value"]

    def boot(sn: str, queues: list[int]):
        return ec2.run_instances(
            ImageId=image, InstanceType=_SIZE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[
                {"DeviceIndex": d, "SubnetId": sn, "EnaQueueCount": q, "DeleteOnTermination": True}
                for d, q in enumerate(queues)
            ],
            TagSpecifications=[
                {"ResourceType": r, "Tags": mark} for r in ("instance", "volume", "network-interface")
            ],
        )

    first = subnet_in(0)
    # 1 + 1 + 3 stays inside the pool of 6, so only the per-interface cap is broken.
    code, msg = _rejection(lambda: boot(first, [1, 1, _EACH + 1]))
    assert code == "InvalidParameterValue", f"launch with 3 queues on device 2 gave {code!r}"
    assert msg == (
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_EACH}"
    ), f"launch with 3 queues on device 2 gave message {msg!r}"
    nothing = ec2.describe_instances(
        Filters=[{"Name": "tag:sim2real", "Values": [tagval]}]
    )["Reservations"]
    assert nothing == [], f"the refused launch left {len(nothing)} reservation(s) behind"
    loose = ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [first]}]
    )["NetworkInterfaces"]
    assert loose == [], f"the refused launch left {len(loose)} interface(s) in the subnet"

    # Zone capacity for a size comes and goes; the next offered zone is tried on that code only.
    iid = None
    for index in range(len(healthy)):
        sn = first if index == 0 else subnet_in(index)
        try:
            iid = boot(sn, [_EACH, _EACH, _EACH])["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
            continue
        ctx.on_cleanup(_cleanup(lambda i=iid: _stop_and_wait(ec2, i), "InvalidInstanceID.NotFound"))
        break
    assert iid, f"no capacity for {_SIZE} in any of {healthy!r}"
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    _by_device(ec2, iid, {0: _EACH, 1: _EACH, 2: _EACH})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
