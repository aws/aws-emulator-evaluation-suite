"""terminate-instances-lists-every-instance-of-a-two-instance-request."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-instances-lists-every-instance-of-a-two-instance-request"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_TYPE = "t3.nano"


def _until(ctx, read, done, what: str, cap_s: float = 600.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(cap_s, left - 150.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(2)


def _drop_network(fn, label: str) -> None:
    """Delete a VPC or subnet, waiting out interfaces a terminated instance still releases."""
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 * 2 ** attempt, 30))
    raise AssertionError(f"{label} stayed in use")


def _states(ec2, ids: list) -> dict:
    """Instance id -> state name; an id not yet visible reads as 'unseen'."""
    try:
        found = ec2.describe_instances(InstanceIds=ids)["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return {i: "unseen" for i in ids}
        raise
    return {inst["InstanceId"]: inst["State"]["Name"] for r in found for inst in r["Instances"]}


def _newest_al2023(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is available"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_offering(ec2, instance_type: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {instance_type!r}"
    return usable[0]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Terminating two running instances in one request lists each exactly once in
    TerminatingInstances, moving from running, and both then reach terminated.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_TerminateInstances.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-term2-")

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                                {"Key": "Name", "Value": label}]}]

    ami = _newest_al2023(ec2)
    zone = _zone_offering(ec2, _TYPE)
    vpc_id = ec2.create_vpc(CidrBlock="10.181.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_network(lambda: ec2.delete_vpc(VpcId=vpc_id), "vpc"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.181.8.0/24", AvailabilityZone=zone,
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_network(lambda: ec2.delete_subnet(SubnetId=subnet_id), "subnet"))

    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=2, MaxCount=2, SubnetId=subnet_id,
        TagSpecifications=spec("instance") + spec("volume"),
    )["Instances"]
    ids = sorted(i["InstanceId"] for i in launched)

    def terminate_all(pinned=tuple(ids)) -> None:
        ec2.terminate_instances(InstanceIds=list(pinned))
        _until(ctx, lambda: _states(ec2, list(pinned)),
               lambda s: set(s.values()) == {"terminated"}, "cleanup termination")

    ctx.on_cleanup(terminate_all)
    assert len(ids) == 2, f"RunInstances with MinCount 2 launched {len(ids)} instance(s)"

    _until(ctx, lambda: _states(ec2, ids),
           lambda s: len(s) == 2 and set(s.values()) <= {"running", "terminated", "shutting-down"}
           and "unseen" not in s.values(),
           "instances starting")
    before = _states(ec2, ids)
    assert set(before.values()) == {"running"}, f"instances did not both reach running: {before!r}"

    changes = ec2.terminate_instances(InstanceIds=ids)["TerminatingInstances"]
    listed = [c["InstanceId"] for c in changes]
    assert sorted(listed) == ids, (
        f"TerminatingInstances listed {sorted(listed)!r}, expected each of {ids!r} once"
    )
    for change in changes:
        assert change["PreviousState"]["Name"] == "running", f"previous state was not running: {change!r}"
        assert change["CurrentState"]["Name"] in ("shutting-down", "terminated"), (
            f"current state after TerminateInstances: {change!r}"
        )

    final = _until(ctx, lambda: _states(ec2, ids),
                   lambda s: set(s.values()) == {"terminated"}, "termination")
    assert final == {i: "terminated" for i in ids}, f"final instance states: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
