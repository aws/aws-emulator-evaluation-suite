"""compute-environment-tags-over-fifty-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'compute-environment-tags-over-fifty-rejected'
GROUP = 'validation'
SERVICES = ['batch']


def _tags(count: int, owner: str) -> dict:
    """``count`` entries: an owner tag plus numbered filler keys."""
    out = {"sim2real": owner}
    for i in range(1, count):
        out[f"bound-{i:02d}"] = f"value-{i:02d}"
    return out


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the refusal ``fn`` raises; a success raises naming it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A compute environment's tags map holds at most 50 entries: 51 are refused and create nothing,
    while exactly 50 are accepted and every entry reads back through both tag surfaces.
    """
    batch = ctx.client("batch")
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-behav-cetag-")
    live: set[str] = set()

    def spec(kind: str, name: str) -> list:
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]

    vpc = ec2.create_vpc(CidrBlock="10.182.0.0/24", TagSpecifications=spec("vpc", base))["Vpc"]["VpcId"]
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
        VpcId=vpc, CidrBlock="10.182.0.0/26", AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet", base),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_guarded(live, lambda s=subnet: ec2.delete_subnet(SubnetId=s)))
    assert subnet.startswith("subnet-"), f"CreateSubnet returned id {subnet!r}"
    group = ec2.create_security_group(
        VpcId=vpc, GroupName=base, Description="compute environment tag limit",
        TagSpecifications=spec("security-group", base),
    )["GroupId"]
    ctx.on_cleanup(_guarded(live, lambda g=group: ec2.delete_security_group(GroupId=g)))
    assert group.startswith("sg-"), f"CreateSecurityGroup returned id {group!r}"
    resources = {"type": "FARGATE", "maxvCpus": 1, "subnets": [subnet], "securityGroupIds": [group]}

    over = f"{base}-over"
    code, message, request_id = _refusal(lambda: _create(batch, ctx, live, over, resources, _tags(51, CHECK)))
    assert code == "ClientException", f"51 tags answered {code!r}, expected ClientException"
    expected = f"Error executing request, Exception : Number of tags exceeds 50., RequestId: {request_id}"
    assert message == expected, f"51 tags answered message {message!r}, expected {expected!r}"
    assert _environments(batch, [over]) == [], "the refused request left a compute environment behind"

    limit = _tags(50, CHECK)
    arn = _create(batch, ctx, live, base, resources, limit)["computeEnvironmentArn"]
    assert arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:compute-environment/{base}", (
        f"CreateComputeEnvironment returned ARN {arn!r}"
    )
    described = _wait_settled(batch, base, {"VALID"}, ctx.time_left() - 10)
    assert described["tags"] == limit, f"described tags {described['tags']!r}, expected the 50 sent"
    listed = batch.list_tags_for_resource(resourceArn=arn)["tags"]
    assert listed == limit, f"ListTagsForResource returned {listed!r}, expected the 50 sent"
    assert described["state"] == "ENABLED", f"compute environment state is {described['state']!r}"


def _create(batch, ctx, live: set[str], name: str, resources: dict, tag_map: dict) -> dict:
    """Create a Fargate compute environment and register its delete before anything is asserted."""
    created = batch.create_compute_environment(
        computeEnvironmentName=name, type="MANAGED", state="ENABLED",
        computeResources=resources, tags=tag_map,
    )
    live.add(name)
    ctx.on_cleanup(lambda n=name: _delete_environment(batch, n, live))
    return created


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
