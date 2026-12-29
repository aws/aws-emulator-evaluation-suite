"""unlimited-credit-option-on-a-fixed-performance-instance-is-accepted-and-reads-back."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unlimited-credit-option-on-a-fixed-performance-instance-is-accepted-and-reads-back"
GROUP = "credit-specification"
SERVICES = ["ec2"]

_BURSTABLE = "t4g.nano"
_FIXED = "c7g.medium"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"


def _subnet_for_both(ec2, net) -> str:
    """A shared-network subnet in a zone that offers both instance types."""
    zones = None
    for itype in (_BURSTABLE, _FIXED):
        offered = {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [itype]}],
            )["InstanceTypeOfferings"]
        }
        zones = offered if zones is None else zones & offered
    usable = [az for az in net.availability_zones if az in zones]
    assert usable, f"no zone of {net.availability_zones!r} offers both types; offered {sorted(zones)!r}"
    return net.subnets[usable[0]]


def _terminate(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _launch(ctx, ec2, ami: str, subnet: str, itype: str) -> str:
    name = ctx.unique_name("sim2real-cpucred-")
    tagset = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    resp = ec2.run_instances(
        ImageId=ami,
        InstanceType=itype,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tagset},
            {"ResourceType": "volume", "Tags": tagset},
        ],
    )
    instance_id = resp["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda i=instance_id: _terminate(ec2, i))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"RunInstances returned id {instance_id!r}"
    )
    return instance_id


def _read_until(ec2, instance_id: str, want: str, budget_s: float) -> list:
    """Poll the instance's credit option until it reads ``want``; return the last values read."""
    deadline = time.monotonic() + budget_s
    while True:
        specs = ec2.describe_instance_credit_specifications(InstanceIds=[instance_id])[
            "InstanceCreditSpecifications"
        ]
        seen = [s.get("CpuCredits") for s in specs if s["InstanceId"] == instance_id]
        if seen == [want] or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A fixed-performance instance reads the standard credit option, accepts a change to unlimited
    in the same request that moves a burstable instance to standard, and reads unlimited back.
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the public AL2023 arm64 parameter held {ami!r}"
    subnet = _subnet_for_both(ec2, ctx.network())

    burstable = _launch(ctx, ec2, ami, subnet, _BURSTABLE)
    fixed = _launch(ctx, ec2, ami, subnet, _FIXED)
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[burstable, fixed], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 240.0))
    burstable_before = _read_until(ec2, burstable, "unlimited", budget)
    assert burstable_before == ["unlimited"], (
        f"a new {_BURSTABLE} read credit option {burstable_before!r}, not 'unlimited'"
    )
    fixed_before = _read_until(ec2, fixed, "standard", budget)
    assert fixed_before == ["standard"], (
        f"a new {_FIXED} read credit option {fixed_before!r}, not 'standard'"
    )

    answer = ec2.modify_instance_credit_specification(
        InstanceCreditSpecifications=[
            {"InstanceId": burstable, "CpuCredits": "standard"},
            {"InstanceId": fixed, "CpuCredits": "unlimited"},
        ]
    )
    applied = {s["InstanceId"] for s in answer.get("SuccessfulInstanceCreditSpecifications", [])}
    assert applied == {burstable, fixed}, (
        f"expected both instances applied, got {len(applied)} id(s), "
        f"burstable in it: {burstable in applied}, fixed in it: {fixed in applied}"
    )
    failed = [
        (u["Error"]["Code"], u["Error"]["Message"])
        for u in answer.get("UnsuccessfulInstanceCreditSpecifications", [])
    ]
    assert failed == [], f"the request listed refused entries: {failed!r}"

    burstable_after = _read_until(ec2, burstable, "standard", budget)
    assert burstable_after == ["standard"], (
        f"the burstable instance read {burstable_after!r} after the change, not 'standard'"
    )
    fixed_after = _read_until(ec2, fixed, "unlimited", budget)
    assert fixed_after == ["unlimited"], (
        f"the fixed-performance instance read {fixed_after!r} after the change, not 'unlimited'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
