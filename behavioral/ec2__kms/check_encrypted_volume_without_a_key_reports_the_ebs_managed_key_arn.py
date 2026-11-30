"""encrypted-volume-without-a-key-reports-the-ebs-managed-key-arn."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "encrypted-volume-without-a-key-reports-the-ebs-managed-key-arn"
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


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """An encrypted volume created without KmsKeyId is encrypted under the account's EBS default
    key, and DescribeVolumes names that key by its full ARN once the volume is available.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html"""
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-ebsdefkey-")
    zone = _zone(ec2)
    default_ref = ec2.get_ebs_default_kms_key_id()["KmsKeyId"]
    managed = kms.describe_key(KeyId=default_ref)["KeyMetadata"]["Arn"]
    created = ec2.create_volume(AvailabilityZone=zone, Size=1, VolumeType="gp3", Encrypted=True,
                                TagSpecifications=_tag_spec("volume", name))
    volume_id = created["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"))
    assert created["Encrypted"] is True, f"CreateVolume reported Encrypted={created['Encrypted']!r}"
    described = _poll(lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0],
                      lambda v: v["State"] == "available", what=f"{volume_id} available")
    assert described.get("KmsKeyId") == managed, (
        f"DescribeVolumes KmsKeyId is {described.get('KmsKeyId')!r}, expected the account default {managed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
