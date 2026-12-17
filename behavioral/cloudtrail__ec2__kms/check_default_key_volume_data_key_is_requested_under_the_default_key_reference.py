"""default-key-volume-data-key-is-requested-under-the-default-key-reference."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-key-volume-data-key-is-requested-under-the-default-key-reference"
GROUP = "audit"
SERVICES = ["cloudtrail", "ec2", "kms"]


def _undo(fn, *gone: str):
    """Run ``fn`` as a teardown; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _volume_state(ec2, volume_id: str) -> str:
    try:
        vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return "gone"
        raise
    return vols[0]["State"] if vols else "gone"


def _wait_volume(ec2, volume_id: str, wanted: set[str], budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        state = _volume_state(ec2, volume_id)
        if state in wanted:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"volume {volume_id} still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_volume(ec2, volume_id: str) -> None:
    ec2.delete_volume(VolumeId=volume_id)
    _wait_volume(ec2, volume_id, {"gone", "deleted"}, 300)


def _data_key_records(ct, since, volume_id: str) -> list[dict]:
    """GenerateDataKeyWithoutPlaintext records whose encryption context names ``volume_id``."""
    found = []
    kwargs = {"LookupAttributes": [{"AttributeKey": "EventName",
                                    "AttributeValue": "GenerateDataKeyWithoutPlaintext"}],
              "StartTime": since}
    while True:
        page = ct.lookup_events(**kwargs)
        for event in page.get("Events", []):
            record = json.loads(event["CloudTrailEvent"])
            params = record.get("requestParameters") or {}
            if (params.get("encryptionContext") or {}).get("aws:ebs:id") == volume_id:
                found.append(record)
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Encrypting a new volume under the EBS default key makes EBS request its data key from KMS
    with GenerateDataKeyWithoutPlaintext under the default key reference, bound to the volume id.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/ct-ec2one.html"""
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-ebsdk-")

    default_ref = ec2.get_ebs_default_kms_key_id()["KmsKeyId"]
    key = kms.describe_key(KeyId=default_ref)["KeyMetadata"]
    here = rf"arn:aws:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    key_shape = here + r":key/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    alias_shape = rf"(?:{here}:)?alias/[A-Za-z0-9/_-]+"
    assert re.fullmatch(alias_shape, default_ref) or re.fullmatch(key_shape, default_ref), (
        f"default key reference {default_ref!r} is no alias, alias ARN or key ARN here")
    assert re.fullmatch(key_shape, key["Arn"]), f"default key ARN {key['Arn']!r} is not a key ARN here"
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "DescribeAvailabilityZones listed no available zone"

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    volume_id = ec2.create_volume(
        AvailabilityZone=zones[0], Size=1, VolumeType="gp3", Encrypted=True,
        TagSpecifications=[{"ResourceType": "volume",
                            "Tags": [{"Key": "Name", "Value": name},
                                     {"Key": "sim2real", "Value": CHECK}]}])["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]+", volume_id), f"{volume_id!r} is not a vol- id"
    ctx.on_cleanup(_undo(lambda v=volume_id: _delete_volume(ec2, v), "InvalidVolume.NotFound"))
    _wait_volume(ec2, volume_id, {"available"}, 300)
    vol = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    assert vol.get("KmsKeyId") == key["Arn"], (
        f"volume KmsKeyId {vol.get('KmsKeyId')!r}, expected the default key {key['Arn']!r}")

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget = max(30.0, min(1200.0, left - 360.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    records = _data_key_records(ct, since, volume_id)
    while not records:
        assert time.monotonic() < deadline, (
            f"no GenerateDataKeyWithoutPlaintext record for {volume_id} on the default key "
            f"within {budget:.0f}s")
        # LookupEvents allows two requests a second per account and its records lag minutes
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
        records = _data_key_records(ct, since, volume_id)

    record = records[0]
    params = record["requestParameters"]
    assert record.get("eventSource") == "kms.amazonaws.com", (
        f"data key record came from {record.get('eventSource')!r}")
    assert params.get("keyId") == default_ref, (
        f"the data key request named keyId {params.get('keyId')!r}, expected the default key "
        f"reference {default_ref!r}")
    assert params.get("encryptionContext") == {"aws:ebs:id": volume_id}, (
        f"encryption context was {params.get('encryptionContext')!r}")
    arns = [r.get("ARN") for r in record.get("resources") or []]
    assert arns == [key["Arn"]], f"record resources were {arns!r}, expected [{key['Arn']!r}]"
    assert record.get("errorCode") is None, f"the data key request failed: {record.get('errorCode')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
