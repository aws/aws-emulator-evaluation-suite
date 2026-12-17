"""ram-volume-share-swaps-view-permission-for-copy-access."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ram-volume-share-swaps-view-permission-for-copy-access"
GROUP = "sharing"
SERVICES = ["ec2", "ram"]

_VIEW = "AWSRAMDefaultPermissionEBSVolume"
_COPY = "AWSRAMPermissionEBSVolumeCopyAccess"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, ok, what, budget_s=120.0):
    """Read until ``ok`` holds for the value; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _first_zone(ec2) -> str:
    names = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert names, "the region reported no available Availability Zone"
    return names[0]


def _remove_volume(ec2, volume_id):
    """Delete the volume and wait for EBS to report it gone, before its key is retired."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise
    ec2.get_waiter("volume_deleted").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _retire_key(kms, key_id):
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _permissions(ram, share_arn):
    perms = ram.list_resource_share_permissions(resourceShareArn=share_arn)["permissions"]
    return sorted((p["arn"], p.get("resourceType")) for p in perms)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A share holding an EBS volume starts with the view-only AWS managed volume permission, and
    replacing it with the copy-access permission leaves exactly that one, the volume still shared.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/share-volume.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    ram = ctx.client("ram")

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-vol-perm-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = key["KeyId"]
    ctx.on_cleanup(lambda: _retire_key(kms, key_id))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", key_id), (
        f"KeyId {key_id!r} is not a key id"
    )
    key_form = re.fullmatch(
        rf"arn:([a-z-]+):kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}", key["Arn"]
    )
    assert key_form, f"key Arn {key['Arn']!r} does not name the key"
    partition = key_form.group(1)
    view = f"arn:{partition}:ram::aws:permission/{_VIEW}"
    copy = f"arn:{partition}:ram::aws:permission/{_COPY}"

    volume_id = ec2.create_volume(
        AvailabilityZone=_first_zone(ec2), Size=1, VolumeType="gp3", Encrypted=True,
        KmsKeyId=key_id,
        TagSpecifications=[
            {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["VolumeId"]
    ctx.on_cleanup(lambda: _remove_volume(ec2, volume_id))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), (
        f"VolumeId {volume_id!r} is not a volume id"
    )
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    volume = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    volume_arn = volume["VolumeArn"]
    assert volume_arn == f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:volume/{volume_id}", (
        f"VolumeArn {volume_arn!r} does not name the volume"
    )

    share_arn = ram.create_resource_share(
        name=ctx.unique_name("sim2real-xsvc-vol-perm-share-"),
        resourceArns=[volume_arn],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["resourceShare"]["resourceShareArn"]
    ctx.on_cleanup(
        _teardown(lambda: ram.delete_resource_share(resourceShareArn=share_arn),
                  "UnknownResourceException")
    )
    assert re.fullmatch(
        rf"arn:{partition}:ram:{re.escape(ctx.region)}:{ctx.account}:resource-share/[0-9a-f-]+",
        share_arn,
    ), f"resourceShareArn {share_arn!r} is not a resource share ARN"

    want_view = [(view, "ec2:Volume")]
    initial = _poll(lambda: _permissions(ram, share_arn), lambda p: p == want_view,
                    "the view permission alone on the share")
    assert initial == want_view, (
        f"a volume share created with no permission holds {initial!r}"
    )

    ram.associate_resource_share_permission(
        resourceShareArn=share_arn, permissionArn=copy, replace=True
    )
    want_copy = [(copy, "ec2:Volume")]
    swapped = _poll(
        lambda: _permissions(ram, share_arn),
        lambda p: p == want_copy,
        "the copy-access permission alone on the share",
    )
    assert swapped == want_copy, (
        f"after the replace the share holds {swapped!r}"
    )

    # The swap changes what consumers may do, never which volume the share holds.
    pages = ram.get_paginator("list_resources").paginate(
        resourceOwner="SELF", resourceShareArns=[share_arn]
    )
    listed = sorted((r["arn"], r["type"]) for page in pages for r in page["resources"])
    assert listed == [(volume_arn, "ec2:Volume")], f"share resources after the swap: {listed!r}"
    after = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    assert after["State"] == "available", f"volume after the swap: state {after['State']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
