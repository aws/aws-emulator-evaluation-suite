"""unlimited-credit-specification-still-listed-after-resize-to-a-non-burstable-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unlimited-credit-specification-still-listed-after-resize-to-a-non-burstable-type"
GROUP = "burstable-credits"
SERVICES = ["ec2"]

_BURSTABLE = "t3.micro"
_FIXED = "m5.large"
_VPC_CIDR = "10.73.0.0/16"
_SUBNET_CIDR = "10.73.1.0/24"
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")
_GONE = ("InvalidInstanceID.NotFound", "InvalidSubnetID.NotFound", "InvalidVpcID.NotFound")


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _only_not_found(undo):
    """A cleanup that treats only a not-found answer as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float = 600.0):
    """Read until ``done(value)``; raise naming ``what`` when the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _delete_when_free(fn, attempts: int = 10) -> None:
    """Delete once dependents drain: back off on DependencyViolation, bounded."""
    pause = 2.0
    for n in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or n == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _describe(ec2, iid: str) -> dict:
    try:
        res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return {}
        raise
    return res[0]["Instances"][0] if res else {}


def _state(ec2, iid: str):
    return _describe(ec2, iid).get("State", {}).get("Name")


def _terminate(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    _poll(lambda: _state(ec2, iid), lambda s: s in ("terminated", None), f"{iid} terminated")


def _zone(ec2) -> str:
    def offered(kind: str) -> set[str]:
        return {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [kind]}],
            )["InstanceTypeOfferings"]
        }

    both = offered(_BURSTABLE) & offered(_FIXED)
    live = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in both
    )
    assert live, f"no available zone offers both {_BURSTABLE} and {_FIXED}: {sorted(both)!r}"
    return live[0]


def _image(ec2) -> str:
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-minimal-2023.*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert imgs, "no Amazon-owned AL2023 minimal x86_64 image is listed in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _credit_listing(ec2) -> dict[str, str]:
    """Every instance DescribeInstanceCreditSpecifications lists when given no instance ids."""
    out: dict[str, str] = {}
    for page in ec2.get_paginator("describe_instance_credit_specifications").paginate(
        PaginationConfig={"PageSize": 1000}
    ):
        for spec in page["InstanceCreditSpecifications"]:
            out[spec["InstanceId"]] = spec["CpuCredits"]
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance launched burstable with unlimited credits stays in the id-less credit
    specification listing as unlimited after a resize to a non-burstable type, while a burstable
    twin launched standard is not listed.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/burstable-performance-instances-how-to.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-cresize")
    zone = _zone(ec2)
    image = _image(ec2)

    vpc = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_only_not_found(lambda: _delete_when_free(lambda: ec2.delete_vpc(VpcId=vpc))))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone,
        TagSpecifications=_tagged("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_only_not_found(
        lambda: _delete_when_free(lambda: ec2.delete_subnet(SubnetId=subnet))))

    def launch(credits: str) -> str:
        iid = ec2.run_instances(
            ImageId=image, InstanceType=_BURSTABLE, MinCount=1, MaxCount=1, SubnetId=subnet,
            CreditSpecification={"CpuCredits": credits},
            TagSpecifications=_tagged("instance", name) + _tagged("volume", name),
        )["Instances"][0]["InstanceId"]
        ctx.on_cleanup(_only_not_found(lambda i=iid: _terminate(ec2, i)))
        assert _INSTANCE_ID.fullmatch(iid), f"RunInstances returned instance id {iid!r}"
        return iid

    resized = launch("unlimited")
    twin = launch("standard")

    _poll(lambda: _state(ec2, resized), lambda s: s == "running", "instance running")
    ec2.stop_instances(InstanceIds=[resized])
    _poll(lambda: _state(ec2, resized), lambda s: s == "stopped", "instance stopped")
    ec2.modify_instance_attribute(InstanceId=resized, InstanceType={"Value": _FIXED})
    kind = _poll(lambda: _describe(ec2, resized).get("InstanceType"), lambda k: k == _FIXED,
                 f"instance type {_FIXED}", budget_s=120.0)
    assert kind == _FIXED, f"after the resize DescribeInstances reports {kind!r}"

    twin_spec = _poll(
        lambda: ec2.describe_instance_credit_specifications(InstanceIds=[twin])
        ["InstanceCreditSpecifications"],
        lambda v: len(v) == 1, "twin credit specification readable", budget_s=120.0)
    assert twin_spec[0]["CpuCredits"] == "standard", (
        f"the twin launched standard reads {twin_spec[0]['CpuCredits']!r}"
    )

    listing = _poll(lambda: _credit_listing(ec2), lambda m: resized in m,
                    "resized instance in the id-less listing", budget_s=180.0)
    assert listing[resized] == "unlimited", (
        f"the resized instance is listed with CpuCredits {listing[resized]!r}, expected 'unlimited'"
    )
    assert twin not in listing, (
        f"a standard burstable instance must not be in the id-less listing; listed as {listing[twin]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
