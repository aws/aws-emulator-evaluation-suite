"""volume-kms-key-given-by-alias-or-id-is-reported-as-the-key-arn."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-kms-key-given-by-alias-or-id-is-reported-as-the-key-arn"
GROUP = "representation"
SERVICES = ['ec2', 'kms']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_spec(rtype: str, name: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": name}]}]


def _zone(ec2) -> str:
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
    return sorted(z["ZoneName"] for z in zones)[0]


def _poll(probe, predicate, *, what: str, budget_s: float = 240.0, interval_s: float = 2.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if predicate(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not met within {budget_s}s; last value {value!r}")
        time.sleep(interval_s)


def _volume_gone(ec2, vid: str) -> bool:
    try:
        return ec2.describe_volumes(VolumeIds=[vid])["Volumes"][0]["State"] == "deleted"
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return True
        raise


def _delete_volume_until_gone(ec2, vid: str) -> None:
    # EBS deletes the volume in the background, still using its key until it is gone.
    ec2.delete_volume(VolumeId=vid)
    _poll(lambda: _volume_gone(ec2, vid), bool, what=f"{vid} deleted before its key")


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """A customer key named by alias or by key id on CreateVolume is echoed back as given, and
    once the volume is available DescribeVolumes resolves either form to the key's full ARN.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html"""
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-ebskeyref-")
    zone = _zone(ec2)
    key = kms.create_key(Description=name, Tags=[{"TagKey": "Name", "TagValue": name}])["KeyMetadata"]
    key_id, key_arn = key["KeyId"], key["Arn"]
    ctx.on_cleanup(_teardown(lambda: _schedule_key_deletion_checked(kms, KeyId=key_id, PendingWindowInDays=7),
                             "NotFoundException"))
    alias = f"alias/{name}"
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))
    reported = {}
    for label, ref in (("alias", alias), ("key id", key_id)):
        vol = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3", Encrypted=True,
                                KmsKeyId=ref, TagSpecifications=_tag_spec("volume", name))
        vid = vol["VolumeId"]
        ctx.on_cleanup(_teardown(lambda vid=vid: _delete_volume_until_gone(ec2, vid), "InvalidVolume.NotFound"))
        assert vol.get("KmsKeyId") == ref, (
            f"CreateVolume KmsKeyId for {label} is {vol.get('KmsKeyId')!r}, expected the given {ref!r}")
        described = _poll(lambda vid=vid: ec2.describe_volumes(VolumeIds=[vid])["Volumes"][0],
                          lambda v: v["State"] == "available", what=f"{vid} available")
        reported[label] = described.get("KmsKeyId")
    assert reported == {"alias": key_arn, "key id": key_arn}, (
        f"DescribeVolumes KmsKeyId per reference form: {reported!r}, expected {key_arn!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
