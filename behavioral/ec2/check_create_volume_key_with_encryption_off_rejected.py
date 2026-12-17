"""create-volume-key-with-encryption-off-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-volume-key-with-encryption-off-rejected"
GROUP = "volumes"
SERVICES = ["ec2"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_DRY_RUN = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
_REFUSAL = ("InvalidParameterDependency", "The parameter [KmsKeyId] requires the parameter Encrypted to be set.")


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion is accepted only once read so."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _delete_volume_and_wait(ec2, volume_id: str, budget_s: float = 120.0) -> None:
    """Delete a volume wrongly created and poll until it is gone, so the key outlives it."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
                return
            raise
        if not vols or vols[0]["State"] == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"volume still {vols[0]['State']!r} {budget_s}s after its delete")
        time.sleep(2)


def _tag_listing(ec2, names: list[str], control_id: str, budget_s: float) -> set[str]:
    """Ids the tag:Name filter lists, polled until the control volume is listed and available."""
    deadline = time.monotonic() + budget_s
    while True:
        vols = ec2.describe_volumes(Filters=[{"Name": "tag:Name", "Values": names}])["Volumes"]
        states = {v["VolumeId"]: v["State"] for v in vols}
        if states.get(control_id) == "available":
            return set(states)
        if states.get(control_id) == "error" or time.monotonic() > deadline:
            raise AssertionError(f"the control volume reads {states.get(control_id)!r} through its tag filter")
        # A volume leaves 'creating' within seconds; poll at that pace.
        time.sleep(2)


def _answer(ctx, ec2, call) -> tuple[str, str]:
    """(code, message) CreateVolume answers; a volume wrongly created is deleted, then fails."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    volume_id = made.get("VolumeId")
    if volume_id:
        ctx.on_cleanup(lambda v=volume_id: _delete_volume_and_wait(ec2, v))
    raise AssertionError(f"CreateVolume was expected to be refused but created a volume in state {made.get('State')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A KmsKeyId on CreateVolume needs Encrypted true: with Encrypted false the request is refused
    with InvalidParameterDependency and no volume appears, while the same key with Encrypted true is valid."""
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-volkey-")

    zones = sorted(
        z["ZoneId"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reported no available Availability Zone"
    zone_id = zones[0]
    assert re.fullmatch(r"[a-z]+\d*-az\d+", zone_id), f"DescribeAvailabilityZones returned a ZoneId not of the form <code>-az<n>: {zone_id!r}"

    key_arn = kms.create_key(
        Description=f"{label} volume key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}", key_arn), (
        f"CreateKey returned an ARN not of the form arn:<partition>:kms:<region>:<account>:key/<uuid>: {key_arn!r}"
    )

    def _spec(name: str) -> list[dict]:
        return [{"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]

    refused_name, control_name = f"{label}-refused", f"{label}-control"
    base = {"AvailabilityZoneId": zone_id, "VolumeType": "gp3", "Size": 1}
    keyed = {"KmsKeyId": key_arn, "TagSpecifications": _spec(refused_name), **base}

    control = _answer(ctx, ec2, lambda: ec2.create_volume(Encrypted=True, DryRun=True, **keyed))
    assert control == _DRY_RUN, f"CreateVolume with the key and Encrypted true, as a dry run, answered {control!r}"

    got = _answer(ctx, ec2, lambda: ec2.create_volume(Encrypted=False, **keyed))
    assert got == _REFUSAL, f"CreateVolume with the key and Encrypted false answered {got!r}, expected {_REFUSAL!r}"

    # Created after the refusal, the control proves the same tag filter finds a volume.
    control_id = ec2.create_volume(TagSpecifications=_spec(control_name), **base)["VolumeId"]
    ctx.on_cleanup(lambda v=control_id: _delete_volume_and_wait(ec2, v))
    assert re.fullmatch(r"vol-[0-9a-f]+", control_id), f"CreateVolume returned an id not of the form vol-<hex>: {control_id!r}"

    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    listed = _tag_listing(ec2, [refused_name, control_name], control_id, budget)
    assert listed == {control_id}, (
        f"the tag filter listed {len(listed)} volume(s); only the control was created, the refused request made none"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
