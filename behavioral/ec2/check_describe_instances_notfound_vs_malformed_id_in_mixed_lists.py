"""describe-instances-notfound-vs-malformed-id-in-mixed-lists."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instances-notfound-vs-malformed-id-in-mixed-lists"
GROUP = "overly-permissive"
SERVICES = ["ec2"]

_GONE_CODES = ("InvalidInstanceID.NotFound",)

_NEVER_ISSUED_ID = "i-00000000000000003"
_NON_HEX_SUFFIX_ID = "i-c0ffee1234abcdefz"

_NOT_FOUND_ALONE = (
    "InvalidInstanceID.NotFound",
    f"The instance ID '{_NEVER_ISSUED_ID}' does not exist",
)
_MALFORMED = (
    "InvalidInstanceID.Malformed",
    f'Invalid id: "{_NON_HEX_SUFFIX_ID}"',
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInstances separates a never-issued well-formed instance ID (NotFound) from one
    with a non-hex suffix (Malformed), and a mixed list naming a real instance plus the
    never-issued one fails the whole call naming only the missing ID."""
    ec2 = ctx.client("ec2")
    instance_id = _launch_instance(ctx, ec2)

    # Positive control: a request naming only the real instance returns exactly it.
    real = _poll(
        lambda: _describe(ec2, instance_id), lambda v: v is not None,
        timeout_s=180.0, interval_s=5.0, what=f"instance {instance_id} becoming describable",
    )
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    found = [i["InstanceId"] for r in reservations for i in r["Instances"]]
    assert found == [instance_id], f"expected exactly [{instance_id}], got {found}"

    expect_error(lambda: ec2.describe_instances(InstanceIds=[_NEVER_ISSUED_ID]), *_NOT_FOUND_ALONE)

    expect_error(lambda: ec2.describe_instances(InstanceIds=[_NON_HEX_SUFFIX_ID]), *_MALFORMED)

    expect_error(
        lambda: ec2.describe_instances(InstanceIds=[instance_id, _NEVER_ISSUED_ID]),
        *_NOT_FOUND_ALONE,
    )


def expect_error(fn, code, message):
    """Assert ``fn()`` raises exactly ``(code, message)``; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


def _describe(ec2, instance_id):
    try:
        resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE_CODES:
            return None
        raise
    if not resv or not resv[0].get("Instances"):
        return None
    return resv[0]["Instances"][0]


def _poll(probe, predicate, *, timeout_s, interval_s, what):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{what} was not observed within {timeout_s}s; last saw {last!r}")


def _latest_al2023_ami(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    if not images:
        raise AssertionError("no Amazon Linux 2023 AMI visible in this region")
    images.sort(key=lambda i: i["CreationDate"], reverse=True)
    return images[0]["ImageId"]


def _launch_instance(ctx, ec2) -> str:
    net = ctx.network()
    ami_id = _latest_al2023_ami(ec2)
    offered = {
        o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    usable = [az for az in net.availability_zones if az in offered]
    assert usable, f"no zone of the run's network offers t3.micro: {net.availability_zones!r}"
    subnet_id = net.subnets[usable[0]]

    name = ctx.unique_name("sim2real-behav-ec2-")
    resp = ec2.run_instances(
        ImageId=ami_id,
        InstanceType="t3.micro",
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet_id,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}
        ],
    )
    instance_id = resp["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    return instance_id


def _terminate(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _GONE_CODES:
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
