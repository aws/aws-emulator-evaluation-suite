"""ena-queue-change-on-a-running-instance-rejected-until-it-is-stopped."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-change-on-a-running-instance-rejected-until-it-is-stopped"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m6i.large"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; any error but the resource's own not-found codes is raised."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the change was accepted where a refusal was expected: {result!r}")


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


def _attachment(ec2, interface_id: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[interface_id])[
        "NetworkInterfaces"
    ][0]["Attachment"]


def _wait_state(ec2, instance_id: str, state: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            found = []
        now = found[0]["Instances"][0]["State"]["Name"] if found else None
        if now == state:
            return
        assert time.monotonic() < deadline, f"instance is {now!r} after {budget_s:.0f}s, not {state!r}"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An attached interface's ENA queue count changes only while its instance is stopped: on a
    running one the change is refused and the count kept; stopped, it is set, then reset to default.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered in {sorted(offered)!r}"
    maximum = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"][
        "NetworkCards"
    ][0]["MaximumEnaQueueCountPerInterface"]
    assert maximum == 2, f"{_TYPE} reports {maximum!r} ENA queues per interface at most, not 2"

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-enastop-sg-"),
        Description="sim2real ENA queue change check, no inbound rules",
        VpcId=net.vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))

    marker = ctx.unique_name("sim2real-enastop-")
    labels = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]
    launched = ec2.run_instances(
        ImageId=_IMAGE,
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        NetworkInterfaces=[
            {"DeviceIndex": 0, "SubnetId": net.subnets[zones[0]], "Groups": [group],
             "AssociatePublicIpAddress": False, "DeleteOnTermination": True, "EnaQueueCount": 1}
        ],
        TagSpecifications=[
            {"ResourceType": kind, "Tags": labels}
            for kind in ("instance", "volume", "network-interface")
        ],
    )["Instances"][0]
    instance_id = launched["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda iid=instance_id: _terminate(ec2, iid), "InvalidInstanceID.NotFound")
    )
    interface_id = launched["NetworkInterfaces"][0]["NetworkInterfaceId"]

    _wait_state(ec2, instance_id, "running", min(600.0, (ctx.time_left() or 900) / 3))
    attachment_id = _attachment(ec2, interface_id)["AttachmentId"]

    def change(**fields):
        return lambda: ec2.modify_network_interface_attribute(
            NetworkInterfaceId=interface_id, Attachment={"AttachmentId": attachment_id, **fields}
        )

    got = _refused(change(EnaQueueCount=2))
    assert got == (
        "IncorrectInstanceState", f"The instance '{instance_id}' is not in the 'stopped' state."
    ), f"changing the queue count of a running instance's interface gave {got!r}"
    kept = _attachment(ec2, interface_id).get("EnaQueueCount")
    assert kept == 1, f"after the refused change the attachment reads {kept!r} queues, not 1"

    ec2.stop_instances(InstanceIds=[instance_id])
    _wait_state(ec2, instance_id, "stopped", min(600.0, (ctx.time_left() or 900) / 3))

    got = _refused(change(EnaQueueCount=2 * maximum))
    assert got == (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed value "
        f"of {maximum}",
    ), f"{2 * maximum} queues on a stopped {_TYPE} interface gave {got!r}"
    kept = _attachment(ec2, interface_id).get("EnaQueueCount")
    assert kept == 1, f"after the refused {2 * maximum} the attachment reads {kept!r} queues, not 1"

    change(EnaQueueCount=maximum)()
    now = _attachment(ec2, interface_id).get("EnaQueueCount")
    assert now == maximum, (
        f"the stopped instance's attachment reads {now!r} queues after setting {maximum}"
    )

    change(DefaultEnaQueueCount=True)()
    reset = _attachment(ec2, interface_id)
    assert "EnaQueueCount" not in reset, (
        f"after a reset to the default the attachment still names {reset.get('EnaQueueCount')!r} queues"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
