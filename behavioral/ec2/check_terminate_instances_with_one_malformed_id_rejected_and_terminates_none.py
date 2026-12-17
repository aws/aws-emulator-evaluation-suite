"""terminate-instances-with-one-malformed-id-rejected-and-terminates-none."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-instances-with-one-malformed-id-rejected-and-terminates-none"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_MALFORMED = "i-sim2real-not-hex"
_STATE_CODES = {16: "running", 32: "shutting-down", 48: "terminated"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _refusal(call) -> tuple:
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _state(ec2, instance_id: str) -> dict:
    found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return found[0]["Instances"][0]["State"]


def _await_state(ec2, instance_id: str, name: str, budget_s: float = 600.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = _state(ec2, instance_id)
        except ClientError as exc:
            # A just-launched id may not be readable yet.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            state = {}
        if state.get("Name") == name:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"instance did not reach {name} within {budget_s}s; last {state!r}")
        time.sleep(2)


def _terminate_and_wait(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    # The subnet and VPC are deleted after this and refuse while the instance holds them.
    _await_state(ec2, instance_id, "terminated")


def _image(ec2) -> str:
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "state", "Values": ["available"]},
        {"Name": "architecture", "Values": ["x86_64"]},
    ])["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is available in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}"
    return zones[0]


def _transition(entry: dict) -> tuple:
    return (entry["PreviousState"]["Code"], entry["PreviousState"]["Name"],
            entry["CurrentState"]["Code"], entry["CurrentState"]["Name"])


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A TerminateInstances batch naming one malformed id is refused whole and the real instance keeps
    running; terminating it alone then reports each instance's id with coded previous and current states.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-termbatch-")

    vpc_id = ec2.create_vpc(CidrBlock="10.64.0.0/24",
                            TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.64.0.0/26", AvailabilityZone=_zone(ec2),
                                  TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    instance_id = ec2.run_instances(
        ImageId=_image(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_tagged("instance", name) + _tagged("volume", name),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, instance_id))
    running = _await_state(ec2, instance_id, "running")
    assert running == {"Code": 16, "Name": "running"}, f"a running instance reports {running!r}"

    got = _refusal(lambda: ec2.terminate_instances(InstanceIds=[instance_id, _MALFORMED]))
    expected = ("InvalidInstanceID.Malformed", f"The instance ID '{_MALFORMED}' is malformed")
    assert got == expected, f"a batch with one malformed id answered {got!r}, expected {expected!r}"
    # A refused batch must not terminate later either: read the instance over a settling window.
    settle_until = time.monotonic() + 12.0
    while True:
        still = _state(ec2, instance_id)
        assert still == {"Code": 16, "Name": "running"}, (
            f"the real instance in the refused batch left running: {still!r}"
        )
        if time.monotonic() > settle_until:
            break
        time.sleep(2)

    resp = ec2.terminate_instances(InstanceIds=[instance_id])
    entries = resp["TerminatingInstances"]
    assert [e["InstanceId"] for e in entries] == [instance_id], (
        f"TerminatingInstances should name exactly the one instance, got {len(entries)} entr(ies)"
    )
    first = _transition(entries[0])
    assert first[:2] == (16, "running"), f"PreviousState of a running instance was {first[:2]!r}"
    assert first[3] in ("shutting-down", "terminated"), f"CurrentState after terminate was {first[2:]!r}"
    assert _STATE_CODES[first[2]] == first[3], f"CurrentState code and name disagree: {first[2:]!r}"

    final = _await_state(ec2, instance_id, "terminated")
    assert final == {"Code": 48, "Name": "terminated"}, f"a terminated instance reports {final!r}"

    again = ec2.terminate_instances(InstanceIds=[instance_id])["TerminatingInstances"]
    assert [e["InstanceId"] for e in again] == [instance_id], "a repeat terminate named another instance"
    assert _transition(again[0]) == (48, "terminated", 48, "terminated"), (
        f"a repeat terminate of a terminated instance reported {_transition(again[0])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
