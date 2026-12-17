"""credit-specification-duplicate-instance-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "credit-specification-duplicate-instance-id-rejected"
GROUP = "cpu-credits"
SERVICES = ["ec2"]

_TYPE = "t3.micro"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _swallow(fn, *gone):
    """Run a delete; only the resource's own not-found codes count as already done."""
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _delete_when_free(fn, *gone):
    """Retry a network delete while a terminating instance still holds the subnet."""
    def undo():
        for attempt in range(10):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in gone:
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
                time.sleep(min(2 * 2 ** attempt, 20))
    return undo


def _zone_for(ec2, itype):
    offering = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}],
    ):
        offering.update(o["Location"] for o in page["InstanceTypeOfferings"])
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offering
    )
    assert zones, f"no available zone here offers {itype!r}: offered in {sorted(offering)!r}"
    return zones[0]


def _amazon_linux(ec2):
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "Amazon owns no available Amazon Linux 2023 x86_64 image in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _launch(ctx, ec2, label):
    tag = [{"Key": "sim2real", "Value": label}]
    zone = _zone_for(ec2, _TYPE)
    vpc = ec2.create_vpc(
        CidrBlock="10.64.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_delete_when_free(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.64.8.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _delete_when_free(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")
    )
    instance = ec2.run_instances(
        ImageId=_amazon_linux(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tag},
            {"ResourceType": "volume", "Tags": tag},
        ],
    )["Instances"][0]["InstanceId"]

    def terminate(iid=instance):
        _swallow(lambda: ec2.terminate_instances(InstanceIds=[iid]), "InvalidInstanceID.NotFound")()
        deadline = time.monotonic() + 400
        while True:
            try:
                found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                    return
                raise
            states = [i["State"]["Name"] for r in found for i in r["Instances"]]
            if states == ["terminated"]:
                return
            if time.monotonic() > deadline:
                raise AssertionError(f"instance still {states!r} after terminating it")
            time.sleep(2)

    ctx.on_cleanup(terminate)
    assert instance.startswith("i-"), f"RunInstances answered instance id {instance!r}"
    deadline = time.monotonic() + 400
    while True:
        try:
            found = ec2.describe_instances(InstanceIds=[instance])["Reservations"]
        except ClientError as exc:
            # A new instance id can be unknown to reads for a moment after RunInstances.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            found = []
        states = [i["State"]["Name"] for r in found for i in r["Instances"]]
        if states == ["running"]:
            return instance
        if time.monotonic() > deadline:
            raise AssertionError(f"instance reached {states!r}, never 'running'")
        time.sleep(2)


def _credits(ec2, instance):
    specs = ec2.describe_instance_credit_specifications(InstanceIds=[instance])[
        "InstanceCreditSpecifications"
    ]
    assert [s["InstanceId"] for s in specs] == [instance], (
        f"DescribeInstanceCreditSpecifications for one instance answered {specs!r}"
    )
    return specs[0]["CpuCredits"]


def _settles(ec2, instance, want, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = _credits(ec2, instance)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"CpuCredits stayed {seen!r}, never reached {want!r}")
        time.sleep(2)


def _modify(ec2, instance, mode):
    answer = ec2.modify_instance_credit_specification(
        InstanceCreditSpecifications=[{"InstanceId": instance, "CpuCredits": mode}]
    )
    ok = [s["InstanceId"] for s in answer["SuccessfulInstanceCreditSpecifications"]]
    failed = answer["UnsuccessfulInstanceCreditSpecifications"]
    assert ok == [instance] and failed == [], (
        f"setting CpuCredits {mode!r} reported successful {ok!r} and unsuccessful {failed!r}"
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A running T3 instance takes both standard and unlimited CPU credits, each read back, but a
    request naming the same instance twice is refused and leaves the credit option as it was.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/burstable-performance-instances-how-to.html
    """
    ec2 = ctx.client("ec2")
    instance = _launch(ctx, ec2, CHECK)

    _modify(ec2, instance, "standard")
    _settles(ec2, instance, "standard")
    _modify(ec2, instance, "unlimited")
    _settles(ec2, instance, "unlimited")

    got = _refusal(
        lambda: ec2.modify_instance_credit_specification(
            InstanceCreditSpecifications=[
                {"InstanceId": instance, "CpuCredits": "standard"},
                {"InstanceId": instance, "CpuCredits": "standard"},
            ]
        )
    )
    assert got == (
        "InvalidInstanceCreditSpecification.DuplicateInstanceId",
        "The InstanceCreditSpecification parameter contains duplicate instance IDs. "
        "Correct the parameter and try again.",
    ), f"naming the instance twice was refused with {got!r}"

    for _ in range(3):
        seen = _credits(ec2, instance)
        assert seen == "unlimited", (
            f"after the refused duplicate request CpuCredits reads {seen!r}, not 'unlimited'"
        )

    _modify(ec2, instance, "standard")
    _settles(ec2, instance, "standard")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
