"""disable-application-status-check-suppression-replayed-token-ends-the-newer-window."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-application-status-check-suppression-replayed-token-ends-the-newer-window"
GROUP = "idempotency"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _cap(ctx, want_s: float, reserve_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - reserve_s))


def _instance_state(ec2, instance_id: str) -> str:
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        # A just-launched instance can be unknown to DescribeInstances for a moment.
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "pending"
        raise
    return found[0]["Instances"][0]["State"]["Name"] if found else "pending"


def _wait_state(ec2, instance_id: str, want: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        state = _instance_state(ec2, instance_id)
        if state == want or time.monotonic() > deadline:
            return state
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    """Terminate and wait until terminated, so the security group can then be deleted."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    state = _wait_state(ec2, instance_id, "terminated", 420.0)
    if state != "terminated":
        raise AssertionError(f"instance still {state!r} after terminate")


def _delete_group(ec2, group_id: str) -> None:
    """Delete the group, waiting out the interface release that follows termination."""
    delay = 2.0
    for _ in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("security group still in use after 10 delete attempts")


def _ids(answer: dict, key: str) -> list[str]:
    return sorted(item["InstanceId"] for item in answer.get(key, []))


def _window(answer: dict, instance_id: str, what: str) -> tuple:
    """The (SuppressAt, ResumeAt) the answer reports for the instance, which must have succeeded."""
    failed = [item["InstanceId"] for item in answer.get("UnsuccessfulResults", [])]
    done = [item for item in answer.get("SuccessfulResults", []) if item["InstanceId"] == instance_id]
    assert failed == [] and len(done) == 1, (
        f"{what} did not succeed for the instance alone: {len(done)} successful, failed {failed!r}"
    )
    return done[0].get("SuppressAt"), done[0].get("ResumeAt")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A disable replayed with its ClientToken after suppression is re-enabled ends the newer window
    (its SuppressAt, a new ResumeAt); a disable after a window ended reports that window unchanged.
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    subnets = sorted(
        (s["AvailabilityZone"], s["SubnetId"])
        for s in ec2.describe_subnets(SubnetIds=list(net.subnet_ids))["Subnets"]
        if s["AvailabilityZone"] in offered
    )
    assert subnets, f"no subnet of the network lies in a zone offering {_TYPE}"
    subnet_id = subnets[0][1]

    name = ctx.unique_name("sim2real-behav-ascs-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real instance without inbound rules", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_list}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, group_id))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), (
        f"the created security group id is not of the sg- form ({len(group_id)} characters)"
    )

    launched = ec2.run_instances(
        ImageId=_AMI, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "Groups": [group_id],
                            "AssociatePublicIpAddress": False}],
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": tag_list},
                           {"ResourceType": "volume", "Tags": tag_list}],
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"the launched instance id is not of the i- form ({len(instance_id)} characters)"
    )

    state = _wait_state(ec2, instance_id, "running", _cap(ctx, 300.0, 600.0))
    assert state == "running", f"the instance settled as {state!r}, not running"

    # Suppression is refused for an instance whose status checks are still initializing.
    deadline = time.monotonic() + _cap(ctx, 900.0, 600.0)
    delay = 2.0
    while True:
        enabled = ec2.enable_application_status_check_suppression(InstanceIds=[instance_id])
        if _ids(enabled, "SuccessfulResults") == [instance_id]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"suppression never enabled; last answer {enabled!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)

    token = str(uuid.uuid4())
    first = _window(ec2.disable_application_status_check_suppression(
        InstanceIds=[instance_id], ClientToken=token), instance_id, "the first disable")
    assert first[1] is not None and first[0] <= first[1], (
        f"the first disable reported the window {first!r}, not one it ended"
    )

    again = _window(ec2.enable_application_status_check_suppression(
        InstanceIds=[instance_id]), instance_id, "the re-enable")
    assert again[1] is None and again[0] >= first[1], (
        f"re-enabling reported {again!r}; expected an open window starting after {first!r}"
    )

    replay = _window(ec2.disable_application_status_check_suppression(
        InstanceIds=[instance_id], ClientToken=token), instance_id, "the replayed disable")
    assert (replay[0] == again[0] and replay[1] is not None and replay[1] >= replay[0]
            and replay[1] > first[1]), (
        f"the replayed token reported {replay!r}; expected it to end the window opened at "
        f"{again[0]!r} with a ResumeAt after the first answer's {first!r}"
    )

    repeat = _window(ec2.disable_application_status_check_suppression(
        InstanceIds=[instance_id], ClientToken=str(uuid.uuid4())), instance_id, "a later disable")
    assert repeat == replay, (
        f"disabling an ended window reported {repeat!r}, not the window {replay!r} it already had"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
