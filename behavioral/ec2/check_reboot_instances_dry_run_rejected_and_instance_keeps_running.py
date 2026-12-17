"""reboot-instances-dry-run-rejected-and-instance-keeps-running."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reboot-instances-dry-run-rejected-and-instance-keeps-running"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_AMI_PARAM = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_DRY_RUN_MESSAGE = "Request would have succeeded, but DryRun flag is set."
_BOOTED = re.compile(r"Cloud-init v\. \S+ finished at [^\r\n]*")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _subnet_for_size(ec2, network) -> str:
    """A subnet of the run's network whose zone is available and offers the instance size."""
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}],
    )["InstanceTypeOfferings"]
    offered = {o["Location"] for o in offers}
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    zones = [z for z in network.availability_zones if z in offered and z in up]
    assert zones, f"no zone of the network {network.availability_zones!r} offers {_SIZE}"
    return network.subnets[zones[0]]


def _state(ec2, instance_id: str):
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0]["State"]["Name"] if found else None


def _await_state(ctx, ec2, instance_id: str, want: str, cap_s: float = 400.0) -> None:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    seen = None
    while True:
        seen = _state(ec2, instance_id)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance stayed {seen!r} for {cap:.0f}s, never {want!r}")
        time.sleep(2)


class _Boots:
    """Every distinct cloud-init finished line seen on the instance's latest console, across reads.

    cloud-init prints one finished line per boot with its own timestamp and uptime, and the latest
    buffer may drop an older boot, so the lines are accumulated rather than counted per read.
    """

    def __init__(self, ec2, instance_id: str) -> None:
        self._ec2, self._id, self.seen, self.tail = ec2, instance_id, set(), ""

    def read(self) -> int:
        text = self._ec2.get_console_output(InstanceId=self._id, Latest=True).get("Output") or ""
        self.seen.update(m.strip() for m in _BOOTED.findall(text))
        self.tail = text[-600:]
        return len(self.seen)


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 90.0)))


def _await_boots(ctx, boots: _Boots, want: int, cap_s: float = 480.0) -> int:
    """Poll the console until at least ``want`` boots finished; raise with its tail if never."""
    deadline = _deadline(ctx, cap_s)
    pause = 2.0
    while True:
        count = boots.read()
        if count >= want:
            return count
        if time.monotonic() > deadline:
            raise AssertionError(f"console showed {count} finished boots, never {want}; tail: {boots.tail!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 6.0)


def _terminate(ctx, ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _await_state(ctx, ec2, instance_id, "terminated", cap_s=300.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RebootInstances with DryRun answers DryRunOperation and boots nothing, and the id check still
    applies to an unknown id; each real reboot boots the guest exactly once more.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RebootInstances.html
    """
    ec2 = ctx.client("ec2")
    subnet = _subnet_for_size(ec2, ctx.network())
    marker = ctx.unique_name("sim2real-reboot-dry-")
    tagging = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]
    launched = ec2.run_instances(
        ImageId=_AMI_PARAM, InstanceType=_SIZE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tagging},
            {"ResourceType": "volume", "Tags": tagging},
        ],
    )["Instances"]
    instance_id = launched[0]["InstanceId"]
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ctx, ec2, iid))
    assert len(launched) == 1, f"RunInstances launched {len(launched)} instances, expected 1"
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id has shape {instance_id!r}"
    _await_state(ctx, ec2, instance_id, "running")
    boots = _Boots(ec2, instance_id)
    first = _await_boots(ctx, boots, 1)
    assert first == 1, f"a freshly launched instance's console shows {first} finished boots, not 1"

    started = time.monotonic()
    ec2.reboot_instances(InstanceIds=[instance_id])
    control = _await_boots(ctx, boots, 2)
    latency = time.monotonic() - started
    assert control == 2, f"one real reboot left {control} finished boots on the console, not 2"

    got = _refusal(lambda: ec2.reboot_instances(InstanceIds=[instance_id], DryRun=True))
    assert got == ("DryRunOperation", _DRY_RUN_MESSAGE), f"a dry-run reboot answered {got!r}"

    unknown = "i-0a0000000000beef2"
    got = _refusal(lambda: ec2.reboot_instances(InstanceIds=[unknown], DryRun=True))
    expected = ("InvalidInstanceID.NotFound", f"The instance ID '{unknown}' does not exist")
    assert got == expected, f"a dry-run reboot of a never-issued id answered {got!r}, not {expected!r}"

    # A reboot reached the console within `latency` on this instance just now; holding for three
    # times that, the dry-run's reboot would have shown, so the count must stay where it was.
    until = time.monotonic() + 3.0 * latency
    while time.monotonic() < until:
        held = boots.read()
        assert held == 2, f"after the dry-run reboot the console shows {held} finished boots, not 2"
        # fixed-wait: a spacing between reads of a hold that ends only at its deadline
        # poll-interval: a sparse read keeps the hold within the per-check call budget
        time.sleep(10)
    held = boots.read()
    assert held == 2, f"after holding past the dry-run reboot the console shows {held} finished boots, not 2"
    state = _state(ec2, instance_id)
    assert state == "running", f"after the dry-run reboot the instance is {state!r}"

    ec2.reboot_instances(InstanceIds=[instance_id])
    rebooted = _await_boots(ctx, boots, 3)
    assert rebooted == 3, f"a second real reboot left {rebooted} finished boots on the console, not 3"
    state = _state(ec2, instance_id)
    assert state == "running", f"after the second real reboot the instance is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
