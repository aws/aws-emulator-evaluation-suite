"""terminate-pair-with-one-protected-instance-rejected-and-spares-its-zone-sibling."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminate-pair-with-one-protected-instance-rejected-and-spares-its-zone-sibling"
GROUP = "instance-lifecycle"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_VPC_ID = re.compile(r"vpc-[0-9a-f]{17}")
_SUBNET_ID = re.compile(r"subnet-[0-9a-f]{17}")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{17}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found codes pass."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tag_spec(resource_type: str, name: str) -> dict:
    return {"ResourceType": resource_type,
            "Tags": [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]}


def _states(ec2, ids: list[str]) -> dict:
    """Instance id -> state name; ids not yet visible are absent from the result."""
    try:
        reservations = ec2.describe_instances(InstanceIds=ids)["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return {}
        raise
    return {i["InstanceId"]: i["State"]["Name"] for r in reservations for i in r["Instances"]}


def _wait_all(ec2, ids: list[str], want: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        seen = _states(ec2, ids)
        if seen and all(seen.get(i) == want for i in ids):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances never all reached {want!r} in {budget_s}s: {seen!r}")
        time.sleep(2)


def _terminate_and_wait(ec2, ids: list[str], budget_s: float = 420.0) -> None:
    ec2.terminate_instances(InstanceIds=ids)
    _wait_all(ec2, ids, "terminated", budget_s)


def _protection(ec2, instance_id: str) -> bool:
    return ec2.describe_instance_attribute(
        InstanceId=instance_id, Attribute="disableApiTermination"
    )["DisableApiTermination"]["Value"]


def _lift_protection(ec2, instance_id: str) -> None:
    """Clear termination protection unless the instance is already terminated."""
    if _states(ec2, [instance_id]).get(instance_id) in (None, "terminated"):
        return
    ec2.modify_instance_attribute(InstanceId=instance_id, DisableApiTermination={"Value": False})


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 120.0))


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Terminating two instances of one zone when one is termination-protected is refused and
    terminates neither; lifting the protection lets the same request terminate both.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-term-protected-pair-")

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.74.0.0/16", TagSpecifications=[_tag_spec("vpc", name)]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert _VPC_ID.fullmatch(vpc_id), f"vpc id {vpc_id!r} is not vpc- and 17 hex digits"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.74.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[_tag_spec("subnet", name)],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert _SUBNET_ID.fullmatch(subnet_id), f"subnet id {subnet_id!r} is not subnet- and 17 hex digits"

    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=2, MaxCount=2, SubnetId=subnet_id,
        TagSpecifications=[_tag_spec("instance", name), _tag_spec("volume", name)],
    )["Instances"]
    ids = sorted(i["InstanceId"] for i in launched)
    ctx.on_cleanup(_teardown(lambda pair=tuple(ids): _terminate_and_wait(ec2, list(pair)),
                             "InvalidInstanceID.NotFound"))
    assert len(ids) == 2, f"MinCount=MaxCount=2 launched {len(ids)} instance(s)"
    for instance_id in ids:
        assert _INSTANCE_ID.fullmatch(instance_id), (
            f"instance id {instance_id!r} is not i- and 17 hex digits"
        )
    protected, sibling = ids
    _wait_all(ec2, ids, "running", _budget(ctx, 300.0))

    ec2.modify_instance_attribute(InstanceId=protected, DisableApiTermination={"Value": True})
    ctx.on_cleanup(_teardown(lambda i=protected: _lift_protection(ec2, i),
                             "InvalidInstanceID.NotFound"))
    assert _protection(ec2, protected) is True, "the protected instance does not read protected"
    assert _protection(ec2, sibling) is False, "the sibling reads termination-protected"

    code, msg = _error(lambda: ec2.terminate_instances(InstanceIds=[protected, sibling]))
    assert (code, msg) == (
        "OperationNotPermitted",
        f"The instance '{protected}' may not be terminated. "
        f"Modify its 'disableApiTermination' instance attribute and try again.",
    ), f"terminating a protected instance and its zone sibling answered {(code, msg)!r}"

    # Neither instance moves: the unprotected sibling shares the protected one's zone.
    # fixed-wait: three spaced reads are the freeze detector, not a wait for a condition.
    for _ in range(3):
        seen = _states(ec2, ids)
        assert seen == {protected: "running", sibling: "running"}, (
            f"after the refused terminate the pair reads {seen!r}; both must still run"
        )
        time.sleep(2)

    ec2.modify_instance_attribute(InstanceId=protected, DisableApiTermination={"Value": False})
    assert _protection(ec2, protected) is False, "lifting the protection did not read back"
    done = ec2.terminate_instances(InstanceIds=[protected, sibling])["TerminatingInstances"]
    assert {t["InstanceId"]: t["PreviousState"]["Name"] for t in done} == {
        protected: "running", sibling: "running"
    }, f"the unprotected retry reported {done!r}"
    _wait_all(ec2, ids, "terminated", _budget(ctx, 420.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
