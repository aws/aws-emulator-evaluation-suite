"""credit-specification-batch-applies-valid-entry-and-lists-malformed-one-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "credit-specification-batch-applies-valid-entry-and-lists-malformed-one-rejected"
GROUP = "cpu-credits"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_TAG_KEY = "sim2real"
_BAD_MODE = "boosted"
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


def _wait_modes(ctx, ec2, ids, wanted: dict, what: str) -> None:
    """Poll DescribeInstanceCreditSpecifications until it reads ``wanted``; raise with the last read."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        specs = ec2.describe_instance_credit_specifications(
            InstanceIds=list(ids))["InstanceCreditSpecifications"]
        seen = {s["InstanceId"]: s["CpuCredits"] for s in specs}
        if seen == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected credit modes {wanted!r}, last read {seen!r}")
        time.sleep(2)


def _network(ctx, ec2, tag_value: str):
    """A VPC, one subnet in a zone that offers the instance type, and a security group."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": _TAG_KEY, "Value": tag_value}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.73.8.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(GroupName=tag_value, Description="credit specification batch",
                                      VpcId=vpc_id, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    return subnet_id, sg_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ModifyInstanceCreditSpecification batch applies its valid entry and reports the entry with an
    unknown CpuCredits value under UnsuccessfulInstanceCreditSpecifications, leaving that one unchanged.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-creditbatch-")
    subnet_id, sg_id = _network(ctx, ec2, name)
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=2, MaxCount=2, SubnetId=subnet_id,
        SecurityGroupIds=[sg_id], CreditSpecification={"CpuCredits": "standard"},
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
    good, bad = ids
    _wait_states(ctx, ec2, ids, "running", 600.0)
    _wait_modes(ctx, ec2, ids, {good: "standard", bad: "standard"}, "both launched with standard credits")

    answer = ec2.modify_instance_credit_specification(InstanceCreditSpecifications=[
        {"InstanceId": good, "CpuCredits": "unlimited"},
        {"InstanceId": bad, "CpuCredits": _BAD_MODE},
    ])
    applied = [s["InstanceId"] for s in answer["SuccessfulInstanceCreditSpecifications"]]
    assert applied == [good], f"SuccessfulInstanceCreditSpecifications must name only the valid entry, got {applied!r}"
    failed = [(u["InstanceId"], u["Error"]["Code"], u["Error"]["Message"])
              for u in answer["UnsuccessfulInstanceCreditSpecifications"]]
    expected = [(bad, "InvalidCpuCredits.Malformed",
                 f"The CpuCredit parameter for instance ID {bad} requires a value of either standard or "
                 f"unlimited. Change the value and try again.")]
    assert failed == expected, (
        f"UnsuccessfulInstanceCreditSpecifications: expected {expected!r}, got {failed!r}"
    )

    _wait_modes(ctx, ec2, ids, {good: "unlimited", bad: "standard"},
                "after the batch the valid entry must read unlimited and the refused one standard")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
