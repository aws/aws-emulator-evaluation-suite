"""ena-queue-count-above-the-m8i-flex-2xlarge-interface-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-above-the-m8i-flex-2xlarge-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8i-flex.2xlarge"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _zone_subnet(ec2, net) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered in {sorted(offered)!r}"
    return net.subnets[zones[0]]


def _launch_spec(subnet: str, group: str, queues: int, marker: str) -> dict:
    labels = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]
    return {
        "ImageId": _IMAGE,
        "InstanceType": _TYPE,
        "MinCount": 1,
        "MaxCount": 1,
        "NetworkInterfaces": [
            {
                "DeviceIndex": 0,
                "SubnetId": subnet,
                "Groups": [group],
                "AssociatePublicIpAddress": False,
                "DeleteOnTermination": True,
                "EnaQueueCount": queues,
            }
        ],
        "TagSpecifications": [
            {"ResourceType": kind, "Tags": labels}
            for kind in ("instance", "volume", "network-interface")
        ],
    }


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    # Polled rather than waited on: the stock waiter gives up on an instance still pending.
    deadline = time.monotonic() + 300
    while True:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = found[0]["Instances"][0]["State"]["Name"] if found else "terminated"
        if state == "terminated":
            return
        assert time.monotonic() < deadline, f"instance still {state!r} 300s after termination"
        time.sleep(2)


def _primary_attachment(ec2, instance_id: str) -> dict:
    """The primary interface's attachment, polled until the new instance is readable."""
    deadline = time.monotonic() + 60
    while True:
        try:
            found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            found = []
        if found:
            nics = found[0]["Instances"][0]["NetworkInterfaces"]
            primary = [n for n in nics if n["Attachment"]["DeviceIndex"] == 0]
            if primary:
                return primary[0]["Attachment"]
        assert time.monotonic() < deadline, f"instance never became readable: {found!r}"
        time.sleep(2)


def _live_instances(ec2, marker: str) -> list[str]:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[
            {"Name": "tag:sim2real", "Values": [marker]},
            {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
        ]
    )
    return [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An m8i-flex.2xlarge interface takes at most 4 ENA queues: 4 is launched and read back on the
    attachment, while 8 is refused at launch and starts no instance.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnet = _zone_subnet(ec2, net)

    cards = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"][
        "NetworkCards"
    ]
    maximum = cards[0]["MaximumEnaQueueCountPerInterface"]
    assert maximum == 4, f"{_TYPE} reports a per-interface ENA queue maximum of {maximum!r}, not 4"

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-enaflex-sg-"),
        Description="sim2real ENA queue limit check, no inbound rules",
        VpcId=net.vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))

    over = ctx.unique_name("sim2real-enaflex-over-")
    got = _refusal(lambda: ec2.run_instances(**_launch_spec(subnet, group, 2 * maximum, over)))
    assert got == (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {maximum}",
    ), f"launching with {2 * maximum} ENA queues on one interface gave {got!r}"
    assert _live_instances(ec2, over) == [], "the refused launch left an instance behind"

    at_limit = ctx.unique_name("sim2real-enaflex-max-")
    launched = ec2.run_instances(**_launch_spec(subnet, group, maximum, at_limit))
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda iid=instance_id: _terminate(ec2, iid), "InvalidInstanceID.NotFound")
    )

    attachment = _primary_attachment(ec2, instance_id)
    assert attachment.get("EnaQueueCount") == maximum, (
        f"the primary attachment reads EnaQueueCount {attachment.get('EnaQueueCount')!r}, "
        f"expected the {maximum} it was launched with"
    )
    assert _live_instances(ec2, at_limit) == [instance_id], (
        f"the launch at the limit is not listed under its own tag: {_live_instances(ec2, at_limit)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
