"""volume-naming-a-key-without-the-encrypted-flag-rejected-and-audited-with-its-code."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-naming-a-key-without-the-encrypted-flag-rejected-and-audited-with-its-code"
GROUP = "audit"
SERVICES = ["cloudtrail", "ec2", "kms"]

_CODE = "InvalidParameterDependency"
_MESSAGE = "The parameter [KmsKeyId] requires the parameter Encrypted to be set."


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting what was made."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {made!r}")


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


def _tagged(label: str) -> list[dict]:
    return [{"ResourceType": "volume",
             "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}]


def _tagged_volumes(ec2, label: str) -> list[str]:
    """Ids of volumes carrying ``label`` as their Name tag."""
    return [v["VolumeId"] for v in ec2.describe_volumes(
        Filters=[{"Name": "tag:Name", "Values": [label]}])["Volumes"]]


def _create_volume_records(ct, since, labels: tuple[str, ...]) -> dict[str, dict]:
    """CreateVolume audit records since ``since``, keyed by which of ``labels`` each one carries."""
    found: dict[str, dict] = {}
    kwargs = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "CreateVolume"}],
              "StartTime": since}
    while True:
        page = ct.lookup_events(**kwargs)
        for event in page.get("Events", []):
            raw = event["CloudTrailEvent"]
            for label in labels:
                if f'"{label}"' in raw:
                    found[label] = json.loads(raw)
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateVolume naming a KMS key without Encrypted is refused with InvalidParameterDependency,
    creates no volume, and is audited with that error code; with Encrypted the same key is used.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html"""
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    ct = ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-keyflag-")
    refused_label = f"{name}-refused"
    control_label = f"{name}-control"

    managed = kms.describe_key(KeyId="alias/aws/ebs")["KeyMetadata"]["Arn"]
    key_shape = rf"arn:aws:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}"
    assert re.fullmatch(key_shape, managed), f"the EBS managed key ARN {managed!r} is not a key ARN here"
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "DescribeAvailabilityZones listed no available zone"
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    made: list[str] = []
    ctx.on_cleanup(lambda: [_undo(lambda v=v: _delete_volume(ec2, v),
                                  "InvalidVolume.NotFound")() for v in made])

    def refused_create():
        out = ec2.create_volume(AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
                                KmsKeyId="alias/aws/ebs", TagSpecifications=_tagged(refused_label))
        made.append(out["VolumeId"])
        return out

    got = _refusal(refused_create)
    assert got == (_CODE, _MESSAGE), f"a key without Encrypted was answered {got!r}"
    control_id = ec2.create_volume(AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
                                   Encrypted=True, KmsKeyId="alias/aws/ebs",
                                   TagSpecifications=_tagged(control_label))["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]+", control_id), f"{control_id!r} is not a vol- id"
    ctx.on_cleanup(_undo(lambda v=control_id: _delete_volume(ec2, v), "InvalidVolume.NotFound"))
    _wait_volume(ec2, control_id, {"available"}, 300)
    vol = ec2.describe_volumes(VolumeIds=[control_id])["Volumes"][0]
    assert vol["Encrypted"] is True and vol.get("KmsKeyId") == managed, (
        f"control volume Encrypted={vol['Encrypted']!r} KmsKeyId={vol.get('KmsKeyId')!r}, "
        f"expected {managed!r}")
    # The same tag filter must find the control volume before its empty answer for the refused
    # label counts as absence.
    found = _tagged_volumes(ec2, control_label)
    deadline = time.monotonic() + 120
    while not found and time.monotonic() < deadline:
        time.sleep(2)
        found = _tagged_volumes(ec2, control_label)
    assert found == [control_id], f"tag:Name filter for the control label found {found!r}"
    stray = _tagged_volumes(ec2, refused_label)
    assert stray == [], f"the refused CreateVolume left volumes {stray!r}"

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget = max(30.0, min(1200.0, left - 360.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    labels = (refused_label, control_label)
    records = _create_volume_records(ct, since, labels)
    while len(records) < 2:
        assert time.monotonic() < deadline, (
            f"audit records found for {sorted(records)!r} only, within {budget:.0f}s")
        # LookupEvents allows two requests a second per account and its records lag minutes
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
        records = _create_volume_records(ct, since, labels)

    refused = records[refused_label]
    # The audit record carries the fault side as a prefix on the code the API returned.
    assert refused.get("errorCode") == f"Client.{_CODE}", (
        f"the refused CreateVolume was audited with errorCode {refused.get('errorCode')!r}")
    assert refused.get("responseElements") is None, (
        f"the refused CreateVolume was audited with responseElements {refused.get('responseElements')!r}")
    control = records[control_label]
    assert control.get("errorCode") is None, (
        f"the control CreateVolume was audited with errorCode {control.get('errorCode')!r}")
    assert (control.get("responseElements") or {}).get("volumeId") == control_id, (
        f"the control record's volumeId is {(control.get('responseElements') or {}).get('volumeId')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
