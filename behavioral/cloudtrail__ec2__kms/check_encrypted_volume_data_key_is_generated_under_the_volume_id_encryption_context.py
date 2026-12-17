"""encrypted-volume-data-key-is-generated-under-the-volume-id-encryption-context."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "encrypted-volume-data-key-is-generated-under-the-volume-id-encryption-context"
GROUP = "ebs-encryption-audit"
SERVICES = ["cloudtrail", "ec2", "kms"]

_EVENT = "GenerateDataKeyWithoutPlaintext"


def _tag_spec(name):
    return [{"ResourceType": "volume",
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "check", "Value": CHECK}]}]


def _volume_state(ec2, volume_id):
    try:
        return ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return "deleted"
        raise


def _wait_volume(ec2, volume_id, want, budget_s=180.0):
    deadline = time.monotonic() + budget_s
    while True:
        state = _volume_state(ec2, volume_id)
        if state in want:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"volume {volume_id} stayed {state!r}, expected one of {want!r}")
        time.sleep(2)


def _delete_volume(ec2, volume_id):
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise
    _wait_volume(ec2, volume_id, ("deleted",))


def _schedule_key_deletion(kms, key_id):
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _key_events(ct, key_arn, since):
    """Every audited GenerateDataKeyWithoutPlaintext request that names this key."""
    found = []
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": _EVENT}], StartTime=since)
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            params = record.get("requestParameters") or {}
            if params.get("keyId") == key_arn or any(
                    r.get("ARN") == key_arn for r in record.get("resources") or []):
                found.append(record)
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Creating a volume encrypted under a customer key makes EBS request a data key from KMS
    whose encryption context is exactly the new volume's id, audited against that key.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/services-ebs.html
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("ebs-audit-ctx-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    key_arn = kms.create_key(Description=f"{name} volume key",
                             Tags=[{"TagKey": "check", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _schedule_key_deletion(kms, key_arn))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"CreateKey returned a key ARN of unexpected shape: {key_arn!r}"

    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    volume_id = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3", Encrypted=True,
                                  KmsKeyId=key_arn, TagSpecifications=_tag_spec(name))["VolumeId"]
    ctx.on_cleanup(lambda: _delete_volume(ec2, volume_id))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"volume id shape: {volume_id!r}"
    state = _wait_volume(ec2, volume_id, ("available", "error"))
    assert state == "available", f"the encrypted volume reached {state!r}"
    vol = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    assert (vol["Encrypted"], vol.get("KmsKeyId")) == (True, key_arn), (
        f"volume encryption reads {(vol['Encrypted'], vol.get('KmsKeyId'))!r}")

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(60.0, min(1500.0, left - 240.0))
    delay = 2.0
    while True:
        events = _key_events(ct, key_arn, since)
        if events:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no {_EVENT} request against the volume's key was audited")
        # Back off toward 20 s: audit delivery takes minutes and LookupEvents is rate limited.
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)

    contexts = [(e.get("eventSource"), (e.get("requestParameters") or {}).get("encryptionContext"))
                for e in events]
    assert contexts == [("kms.amazonaws.com", {"aws:ebs:id": volume_id})], (
        f"data key requests against the key carried {contexts!r}, expected one bound to the volume id")
    named = (events[0].get("requestParameters") or {}).get("keyId")
    assert named == key_arn, f"the audited data key request named key {named!r}, not the volume's key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
