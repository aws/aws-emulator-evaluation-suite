"""tpm-endorsement-key-of-an-instance-without-nitrotpm-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tpm-endorsement-key-of-an-instance-without-nitrotpm-rejected"
GROUP = "nitrotpm"
SERVICES = ["ec2"]

_TYPE = "t3.small"
# Public images resolved at launch: one Windows Server image with NitroTPM enabled, one without.
_WITH_TPM = "resolve:ssm:/aws/service/ami-windows-latest/TPM-Windows_Server-2022-English-Core-Base"
_WITHOUT_TPM = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labelled(*kinds: str) -> list:
    return [{"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": CHECK}]} for k in kinds]


def _describe(ec2, instance_id: str):
    """The instance's DescribeInstances record, or None while it is not visible yet."""
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return reservations[0]["Instances"][0] if reservations else None


def _wait_for(ec2, instance_id: str, state: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        record = _describe(ec2, instance_id)
        now = record["State"]["Name"] if record else None
        if now == state:
            return record
        if time.monotonic() > deadline:
            raise AssertionError(f"instance state is {now!r} after {budget_s:.0f}s, expected {state!r}")
        time.sleep(2)


def _launch(ec2, ctx, image: str, subnet_id: str) -> str:
    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_labelled("instance", "volume"),
    )["Instances"][0]["InstanceId"]

    def _end() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _wait_for(ec2, instance_id, "terminated", 450.0)

    ctx.on_cleanup(_teardown(_end, "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), "a launched instance id is off its form"
    return instance_id


def _ek_answer(ec2, instance_id: str, budget_s: float) -> tuple:
    """The rsa-2048 der answer once AWS publishes it, as (code, message) or ('ok', key bytes)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = ec2.get_instance_tpm_ek_pub(InstanceId=instance_id, KeyType="rsa-2048", KeyFormat="der")
        except ClientError as exc:
            answer = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        else:
            return "ok", base64.b64decode(got["KeyValue"], validate=True)
        if time.monotonic() > deadline:
            return answer
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An instance launched from an image without NitroTPM has no endorsement key: GetInstanceTpmEkPub
    refuses it with InvalidInstanceType, while a twin launched from a NitroTPM image is served one.
    """
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}: offerings {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.78.0.0/16", TagSpecifications=_labelled("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.78.4.0/24", AvailabilityZone=zones[0], TagSpecifications=_labelled("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    plain = _launch(ec2, ctx, _WITHOUT_TPM, subnet_id)
    twin = _launch(ec2, ctx, _WITH_TPM, subnet_id)

    left = ctx.time_left()
    left = 1200.0 if left is None else left
    budget_s = max(30.0, min(600.0, left - 900.0))
    plain_record = _wait_for(ec2, plain, "running", budget_s)
    twin_record = _wait_for(ec2, twin, "running", budget_s)
    support = (plain_record.get("TpmSupport"), twin_record.get("TpmSupport"))
    assert support == (None, "v2.0"), f"TpmSupport reads (plain, twin) = {support!r}"

    served = _ek_answer(ec2, twin, budget_s)
    assert served[0] == "ok" and served[1][:1] == b"\x30", (
        f"the NitroTPM twin was not served a DER endorsement key: {served[:1]!r}"
    )

    refused = _ek_answer(ec2, plain, 0.0)
    expected = ("InvalidInstanceType", "Instance does not have NitroTPM support")
    assert refused == expected, f"the instance without NitroTPM answered {refused!r}"

    still = _describe(ec2, plain)
    assert still is not None and still.get("TpmSupport") is None, (
        f"the refused read changed the plain instance's TpmSupport to {still and still.get('TpmSupport')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
