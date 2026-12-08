"""compute-environment-empty-tags-map-accepted."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = 'compute-environment-empty-tags-map-accepted'
GROUP = 'tagging'
SERVICES = ['batch']


def _environments(batch, names: list[str]) -> list[dict]:
    return batch.describe_compute_environments(computeEnvironments=names)["computeEnvironments"]


def _wait_settled(batch, name: str, wanted: set[str], budget_s: float) -> dict:
    """Poll the environment until its status is one of ``wanted``; INVALID is never waited out."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        found = _environments(batch, [name])
        assert len(found) == 1, f"DescribeComputeEnvironments for {name!r} returned {found!r}"
        status = found[0]["status"]
        if status in wanted:
            return found[0]
        assert status != "INVALID" or "INVALID" in wanted, f"compute environment went INVALID: {status!r}"
        assert time.monotonic() + delay < deadline, f"compute environment still {status!r} at the deadline"
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _delete_environment(batch, name: str, live: set[str]) -> None:
    """Disable, delete and poll until the environment no longer describes; then drop it from ``live``."""
    deadline = time.monotonic() + 480
    found = _environments(batch, [name])
    if found and found[0]["state"] == "ENABLED":
        _wait_settled(batch, name, {"VALID", "INVALID"}, 180)
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    if found:
        _wait_settled(batch, name, {"VALID", "INVALID"}, 180)
        batch.delete_compute_environment(computeEnvironment=name)
    delay = 2.0
    while True:
        found = _environments(batch, [name])
        if not found or found[0]["status"] == "DELETED":
            live.discard(name)
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"compute environment {name!r} still {found[0]['status']!r} after delete")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _guarded(live: set[str], undo):
    """Run a network delete only once no compute environment placed in it is left."""

    def run_undo() -> None:
        if live:
            raise AssertionError(f"compute environments {sorted(live)!r} not confirmed deleted; network kept")
        undo()

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A compute environment created with an empty tags map is accepted, becomes VALID and
    reads back with no tags on either tag surface.
    """
    batch = ctx.client("batch")
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-behav-cenotag-")
    live: set[str] = set()

    def spec(kind: str, name: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]

    vpc = ec2.create_vpc(CidrBlock="10.183.0.0/24", TagSpecifications=spec("vpc", base))["Vpc"]["VpcId"]
    ctx.on_cleanup(_guarded(live, lambda v=vpc: ec2.delete_vpc(VpcId=v)))
    assert vpc.startswith("vpc-"), f"CreateVpc returned id {vpc!r}"
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available zone"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.183.0.0/26", AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet", base),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_guarded(live, lambda s=subnet: ec2.delete_subnet(SubnetId=s)))
    assert subnet.startswith("subnet-"), f"CreateSubnet returned id {subnet!r}"
    group = ec2.create_security_group(
        VpcId=vpc, GroupName=base, Description="compute environment without tags",
        TagSpecifications=spec("security-group", base),
    )["GroupId"]
    ctx.on_cleanup(_guarded(live, lambda g=group: ec2.delete_security_group(GroupId=g)))
    assert group.startswith("sg-"), f"CreateSecurityGroup returned id {group!r}"

    # No tags are sent: the tags member is the subject.
    created = batch.create_compute_environment(
        computeEnvironmentName=base, type="MANAGED", state="ENABLED",
        computeResources={"type": "FARGATE", "maxvCpus": 1, "subnets": [subnet], "securityGroupIds": [group]},
        tags={},
    )
    live.add(base)
    ctx.on_cleanup(lambda n=base: _delete_environment(batch, n, live))
    arn = created["computeEnvironmentArn"]
    assert arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:compute-environment/{base}", (
        f"CreateComputeEnvironment returned ARN {arn!r}"
    )
    described = _wait_settled(batch, base, {"VALID"}, ctx.time_left() - 10)
    assert described["tags"] == {}, f"described tags {described['tags']!r}, expected an empty map"
    assert described["computeResources"]["subnets"] == [subnet], (
        f"described subnets {described['computeResources']['subnets']!r}"
    )
    listed = batch.list_tags_for_resource(resourceArn=arn)["tags"]
    assert listed == {}, f"ListTagsForResource returned {listed!r}, expected an empty map"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
