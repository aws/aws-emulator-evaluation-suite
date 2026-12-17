"""stop-instances-batch-holding-a-terminated-instance-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-instances-batch-holding-a-terminated-instance-rejected"
GROUP = "instance-state"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_TAG_KEY = "sim2real"
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused, but it returned {result!r}")


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(30.0, min(want, left - 120.0))


def _states(ec2, ids):
    found = {}
    for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=list(ids)):
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                found[inst["InstanceId"]] = inst["State"]["Name"]
    return found


def _wait_states(ctx, ec2, ids, wanted: str, budget_s: float) -> None:
    """Poll DescribeInstances until every id in ``ids`` reads ``wanted``."""
    deadline = time.monotonic() + _budget(ctx, budget_s)
    seen = {}
    while True:
        try:
            seen = _states(ec2, ids)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if seen and all(seen.get(i) == wanted for i in ids):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances never all reached {wanted!r}; last read {seen!r}")
        time.sleep(2)


def _network(ctx, ec2, tag_value: str):
    """A VPC, one subnet in a zone that offers the instance type, and a security group."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": _TAG_KEY, "Value": tag_value},
                                                {"Key": "Name", "Value": tag_value}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(GroupName=tag_value, Description="sim2real stop batch",
                                      VpcId=vpc_id, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    return subnet_id, sg_id


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopInstances naming a running and a terminated instance is refused as a whole with
    IncorrectInstanceState for the terminated one, and the running one is left running.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-stopbatch-")
    subnet_id, sg_id = _network(ctx, ec2, name)
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=2, MaxCount=2, SubnetId=subnet_id,
        SecurityGroupIds=[sg_id],
        TagSpecifications=[{"ResourceType": rt, "Tags": [{"Key": _TAG_KEY, "Value": name}]}
                           for rt in ("instance", "volume")],
    )["Instances"]
    ids = [i["InstanceId"] for i in launched]

    def _terminate_all(batch=tuple(ids)):
        ec2.terminate_instances(InstanceIds=list(batch))
        _wait_states(ctx, ec2, batch, "terminated", 600.0)

    ctx.on_cleanup(_teardown(_terminate_all, "InvalidInstanceID.NotFound"), holds_earlier=True)
    assert len(ids) == 2 and all(_INSTANCE_ID.fullmatch(i) for i in ids), (
        f"RunInstances with MinCount=MaxCount=2 returned ids {ids!r}"
    )
    keep, dead = ids
    _wait_states(ctx, ec2, ids, "running", 600.0)

    ec2.terminate_instances(InstanceIds=[dead])
    _wait_states(ctx, ec2, [dead], "terminated", 600.0)

    got = _refusal(lambda: ec2.stop_instances(InstanceIds=[keep, dead]))
    expected = ("IncorrectInstanceState",
                f"This instance '{dead}' is not in a state from which it can be stopped.")
    assert got == expected, f"StopInstances on a running plus a terminated instance: expected {expected!r}, got {got!r}"

    # The refused batch must not have started stopping the running member.
    now = _states(ec2, [keep])
    assert now.get(keep) == "running", (
        f"after the refused batch the running instance must stay 'running', read {now!r}"
    )

    stopping = ec2.stop_instances(InstanceIds=[keep])["StoppingInstances"]
    pairs = [(s["InstanceId"], s["PreviousState"]["Name"]) for s in stopping]
    assert pairs == [(keep, "running")], (
        f"StopInstances on the running instance alone must report it leaving 'running', got {pairs!r}"
    )
    _wait_states(ctx, ec2, [keep], "stopped", 600.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
