"""tpm-endorsement-key-of-an-unsupported-key-type-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tpm-endorsement-key-of-an-unsupported-key-type-rejected"
GROUP = "nitrotpm"
SERVICES = ["ec2"]

_SIZE = "t3.small"
# A public Windows Server image with NitroTPM and UEFI boot enabled, resolved when the instance launches.
_TPM_IMAGE = "resolve:ssm:/aws/service/ami-windows-latest/TPM-Windows_Server-2022-English-Core-Base"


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


def _marked(kind: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}


def _instance_state(ec2, instance_id: str):
    """The instance's state name, or None while DescribeInstances does not list it yet."""
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return None
    return reservations[0]["Instances"][0]["State"]["Name"] if reservations else None


def _await_state(ec2, instance_id: str, target: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while (seen := _instance_state(ec2, instance_id)) != target:
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s:.0f}s the instance is {seen!r}, not {target!r}")
        time.sleep(2)


def _served_key(ec2, instance_id: str, key_type: str, budget_s: float) -> bytes:
    """The DER endorsement key of ``key_type`` once it is published; raise when it never is."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            answer = ec2.get_instance_tpm_ek_pub(InstanceId=instance_id, KeyType=key_type, KeyFormat="der")
            return base64.b64decode(answer["KeyValue"], validate=True)
        except ClientError as exc:
            # A just-started instance's endorsement key may not be published yet.
            if exc.response["Error"]["Code"] != "InstanceTpmEkPub.NotFound":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"no {key_type} endorsement key was served within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetInstanceTpmEkPub refuses the key type rsa-4096 with InvalidParameterValue on a NitroTPM
    instance that is served its rsa-2048 key, and that key is served unchanged after the refusal.
    """
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_SIZE}; the offerings name {len(offered)} zone(s)"

    vpc_id = ec2.create_vpc(CidrBlock="10.79.0.0/16", TagSpecifications=[_marked("vpc")])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.79.8.0/24", AvailabilityZone=zones[0], TagSpecifications=[_marked("subnet")],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    instance_id = ec2.run_instances(
        ImageId=_TPM_IMAGE, InstanceType=_SIZE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[_marked("instance"), _marked("volume")],
    )["Instances"][0]["InstanceId"]

    def _terminate() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _await_state(ec2, instance_id, "terminated", 450.0)

    ctx.on_cleanup(_teardown(_terminate, "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), "the launched instance id is off its form"

    left = ctx.time_left()
    left = 1200.0 if left is None else left
    budget_s = max(30.0, min(600.0, left - 700.0))
    _await_state(ec2, instance_id, "running", budget_s)

    before = _served_key(ec2, instance_id, "rsa-2048", budget_s)
    assert before[:1] == b"\x30", f"the rsa-2048 DER key opens with byte {before[:1].hex()!r}, not a SEQUENCE"

    try:
        accepted = ec2.get_instance_tpm_ek_pub(InstanceId=instance_id, KeyType="rsa-4096", KeyFormat="der")
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"the rsa-4096 key type was served, answering fields {sorted(accepted)!r}")
    assert refused == ("InvalidParameterValue", "Invalid parameter value provided"), (
        f"the rsa-4096 key type answered {refused!r}"
    )

    after = _served_key(ec2, instance_id, "rsa-2048", 0.0)
    assert after == before, "the rsa-2048 endorsement key changed after the refused request"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
