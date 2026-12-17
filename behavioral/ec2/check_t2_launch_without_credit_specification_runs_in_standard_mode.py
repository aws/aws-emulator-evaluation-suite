"""t2-launch-without-credit-specification-runs-in-standard-mode."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "t2-launch-without-credit-specification-runs-in-standard-mode"
GROUP = "burstable-credits"
SERVICES = ["ec2"]

_TYPE = "t2.micro"


def _gone_ok(undo, *codes):
    """Run ``undo``; only the resource's own not-found codes count as already done."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _patient(undo):
    """Retry ``undo`` while a just-released dependency still holds it: at most 8 tries, backing off."""
    def call():
        for attempt in range(8):
            try:
                return undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(min(2 ** attempt, 20))
    return call


def _wait_for(read, done, what, budget_s):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _zone_offering(ec2, itype):
    offered = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [itype]}]
    ):
        offered |= {o["Location"] for o in page["InstanceTypeOfferings"]}
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered and z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, f"no available zone offers {itype}; offered in {sorted(offered)!r}"
    return zones[0]


def _amazon_linux_image(ec2):
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is visible in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _state(ec2, instance_id):
    """The instance's state name, or None while a fresh id is not yet visible to reads."""
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0]["State"]["Name"] if res else None


def _terminate(ec2, instance_id, budget_s):
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(
        lambda: _state(ec2, instance_id),
        lambda s: s == "terminated", f"termination of the {_TYPE} instance", budget_s,
    )


def _credits(ec2, instance_id):
    rows = ec2.describe_instance_credit_specifications(InstanceIds=[instance_id])[
        "InstanceCreditSpecifications"
    ]
    return [r.get("CpuCredits") for r in rows if r.get("InstanceId") == instance_id]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A T2 instance launched with no CreditSpecification runs with the standard credit option,
    and the credit read follows a later switch to unlimited rather than a fixed answer.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/burstable-performance-instances-standard-mode-concepts.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-t2cred-")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    wait_s = max(60.0, min(420.0, left / 4))

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                                {"Key": "Name", "Value": label}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.43.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(_patient(lambda v=vpc_id: ec2.delete_vpc(VpcId=v)),
                            "InvalidVpcID.NotFound"))
    zone = _zone_offering(ec2, _TYPE)
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.43.1.0/24", AvailabilityZone=zone,
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(_patient(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s)),
                            "InvalidSubnetID.NotFound"))

    launched = ec2.run_instances(
        ImageId=_amazon_linux_image(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1,
        SubnetId=subnet_id, TagSpecifications=spec("instance") + spec("volume"),
    )["Instances"]
    instance_id = launched[0]["InstanceId"]
    ctx.on_cleanup(_gone_ok(lambda i=instance_id: _terminate(ec2, i, wait_s),
                            "InvalidInstanceID.NotFound"))
    assert len(launched) == 1, f"MinCount=MaxCount=1 launched {len(launched)} instances"
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id shape {instance_id!r}"

    first = _wait_for(lambda: _credits(ec2, instance_id), lambda r: len(r) == 1,
                      "the instance's credit specification", wait_s)
    assert first == ["standard"], (
        f"a {_TYPE} launched without CreditSpecification reads {first!r}, expected ['standard']"
    )

    _wait_for(
        lambda: _state(ec2, instance_id),
        lambda s: s == "running", "the running state", wait_s,
    )
    out = ec2.modify_instance_credit_specification(
        InstanceCreditSpecifications=[{"InstanceId": instance_id, "CpuCredits": "unlimited"}]
    )
    ok = [r["InstanceId"] for r in out.get("SuccessfulInstanceCreditSpecifications", [])]
    assert ok == [instance_id], (
        f"the switch to unlimited succeeded for {len(ok)} instances, failed with "
        f"{out.get('UnsuccessfulInstanceCreditSpecifications')!r}"
    )
    after = _wait_for(lambda: _credits(ec2, instance_id), lambda r: r == ["unlimited"],
                      "the unlimited credit option", wait_s)
    assert after == ["unlimited"], f"after the switch the credit option reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
