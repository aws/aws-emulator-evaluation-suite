"""attaching-an-encrypted-volume-records-a-grant-scoped-to-that-volume."""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attaching-an-encrypted-volume-records-a-grant-scoped-to-that-volume"
GROUP = "ebs-encryption"
SERVICES = ["cloudtrail", "ebs", "ec2", "kms"]

_INSTANCE_TYPE = "t3.micro"
_IMAGE_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_NETWORK = "10.86.0.0/16"
_SUBNET = "10.86.4.0/24"

_BLOCK_BYTES = 524288
_CONTEXT_KEY = "aws:ebs:id"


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


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; an already pending key is accepted only once read as such."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _new_key(ctx, kms, label: str) -> str:
    meta = kms.create_key(Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}])
    key_id = meta["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms, k))
    arn = meta["KeyMetadata"]["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}", arn
    ), f"CreateKey returned an ARN of unexpected form: {arn!r}"
    return arn


def _delete_volume(ec2, volume_id: str) -> None:
    """Delete the volume and wait until EC2 no longer finds it, so its key outlives it."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
                return
            raise
        if not vols or vols[0]["State"] == "deleted":
            return
        time.sleep(2)
    raise AssertionError(f"volume still present 240 s after its delete: {volume_id}")


def _sealed_snapshot(ctx, ebs, ec2, key_arn: str, label: str) -> str:
    """A one-block snapshot written through the EBS direct API under ``key_arn``, completed."""
    started = ebs.start_snapshot(
        VolumeSize=1, Encrypted=True, KmsKeyArn=key_arn, Description=label,
        Tags=[{"Key": "sim2real", "Value": label}],
    )
    snap = started["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snap: ec2.delete_snapshot(SnapshotId=s),
                             "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), f"StartSnapshot id has odd form: {snap!r}"
    block = (label.encode() * (_BLOCK_BYTES // len(label) + 1))[:_BLOCK_BYTES]
    digest = hashlib.sha256(block).digest()
    ebs.put_snapshot_block(
        SnapshotId=snap, BlockIndex=0, BlockData=block, DataLength=_BLOCK_BYTES,
        Checksum=base64.b64encode(digest).decode(), ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(
        SnapshotId=snap, ChangedBlocksCount=1,
        Checksum=base64.b64encode(hashlib.sha256(digest).digest()).decode(),
        ChecksumAlgorithm="SHA256", ChecksumAggregationMethod="LINEAR",
    )
    deadline = time.monotonic() + 600
    state = None
    while time.monotonic() < deadline:
        state = ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"]
        if state in ("completed", "error"):
            break
        time.sleep(2)
    assert state == "completed", f"the direct-API snapshot ended in state {state!r}, not 'completed'"
    return snap


def _zone(ec2, instance_type: str) -> str:
    """An available zone that offers ``instance_type``."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {instance_type!r}"
    return zones[0]


def _key_events(trail, key_arn: str, since) -> list:
    events = []
    for page in trail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": key_arn}],
        StartTime=since,
    ):
        events.extend(json.loads(e["CloudTrailEvent"]) for e in page["Events"])
    return events


def _poll(read, done, what: str, limit_s: float = 420.0):
    deadline = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {limit_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _instance_state(ec2, instance_id: str) -> str:
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "terminated"
        raise
    return found[0]["Instances"][0]["State"]["Name"] if found else "terminated"


def _terminate(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
    _poll(lambda: _instance_state(ec2, instance_id), lambda s: s == "terminated",
          "instance terminated", limit_s=600.0)


def _detach(ec2, volume_id: str) -> None:
    try:
        ec2.detach_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidAttachment.NotFound",
                                                 "InvalidVolume.NotFound"):
            raise
    _poll(lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
          lambda s: s == "available", "volume detached", limit_s=300.0)


def _volume_grants(kms, key_arn: str, volume_id: str) -> list:
    grants = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_arn):
        grants.extend(
            g for g in page["Grants"]
            if ((g.get("Constraints") or {}).get("EncryptionContextSubset") or {}).get(_CONTEXT_KEY)
            == volume_id
        )
    return grants


def _grant_record(ctx, trail, key_arn: str, volume_id: str, instance: str, since) -> dict:
    """The audited CreateGrant on the key, scoped to the volume, whose grantee is the instance."""
    grantee = re.compile(
        rf"arn:aws[a-z-]*:sts::[0-9]{{12}}:assumed-role/aws:ec2-infrastructure/{re.escape(instance)}"
    )
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(1200.0, left - 600.0))
    pause = 2.0
    while True:
        scoped = []
        for r in _key_events(trail, key_arn, since):
            params = r.get("requestParameters") or {}
            subset = (params.get("constraints") or {}).get("encryptionContextSubset") or {}
            if r.get("eventName") == "CreateGrant" and subset.get(_CONTEXT_KEY) == volume_id:
                scoped.append(r)
        for r in scoped:
            if grantee.fullmatch(str(r["requestParameters"].get("granteePrincipal"))):
                return r
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no audited CreateGrant scoped to the volume named the attached instance as "
                f"grantee; {len(scoped)} grant record(s) scoped to the volume were seen"
            )
        time.sleep(pause)
        pause = min(pause * 2, 16.0)  # LookupEvents allows two requests a second


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """Attaching a volume encrypted under a customer key makes EC2 create a Decrypt-only grant on
    that key for the instance, constrained to the volume's aws:ebs:id encryption context and
    retirable by EC2; KMS lists the grant while the volume is attached.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/how-ebs-encryption-works.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/services-ebs.html
    """
    ebs, ec2 = ctx.client("ebs"), ctx.client("ec2")
    kms, trail, ssm = ctx.client("kms"), ctx.client("cloudtrail"), ctx.client("ssm")
    label = ctx.unique_name("sim2real-xsvc-ebsgrant-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    tagged = [{"Key": "sim2real", "Value": label}]

    key_arn = _new_key(ctx, kms, label)
    snap = _sealed_snapshot(ctx, ebs, ec2, key_arn, label)

    vpc = ec2.create_vpc(CidrBlock=_NETWORK, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tagged}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = _zone(ec2, _INSTANCE_TYPE)
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=_SUBNET, AvailabilityZone=zone,
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tagged}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))

    image = ssm.get_parameter(Name=_IMAGE_PARAMETER)["Parameter"]["Value"]
    instance = ec2.run_instances(
        ImageId=image, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=[{"ResourceType": "instance", "Tags": tagged},
                           {"ResourceType": "volume", "Tags": tagged}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda i=instance: _terminate(ec2, i))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance), f"odd instance id form: {instance!r}"

    volume_id = ec2.create_volume(
        AvailabilityZone=zone, SnapshotId=snap, VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": tagged}],
    )["VolumeId"]
    ctx.on_cleanup(lambda v=volume_id: _delete_volume(ec2, v))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"odd volume id form: {volume_id!r}"
    vol = _poll(lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0],
                lambda v: v["State"] in ("available", "error"), "volume available")
    assert (vol["State"], vol.get("Encrypted"), vol.get("KmsKeyId")) == ("available", True, key_arn), (
        f"the restore reads State={vol['State']!r} Encrypted={vol.get('Encrypted')!r} "
        f"under-snapshot-key={vol.get('KmsKeyId') == key_arn!r}"
    )
    _poll(lambda: _instance_state(ec2, instance), lambda s: s in ("running", "terminated"),
          "instance running")

    ec2.attach_volume(VolumeId=volume_id, InstanceId=instance, Device="/dev/sdf")
    ctx.on_cleanup(lambda v=volume_id: _detach(ec2, v))
    held = _poll(lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0],
                 lambda v: v["State"] == "in-use" and v["Attachments"][0]["State"] == "attached",
                 "volume attached", limit_s=300.0)
    assert held["Attachments"][0]["InstanceId"] == instance, "the volume attached to another instance"

    listed = _poll(lambda: _volume_grants(kms, key_arn, volume_id), bool,
                   "a key grant scoped to the attached volume", limit_s=300.0)
    assert [g["Operations"] for g in listed] == [["Decrypt"]], (
        f"grants on the key scoped to the volume allow {[g['Operations'] for g in listed]!r}, "
        f"expected one grant allowing Decrypt only"
    )

    record = _grant_record(ctx, trail, key_arn, volume_id, instance, since)
    params = record["requestParameters"]
    assert (params.get("operations"), params.get("keyId"), record.get("errorCode")) == (
        ["Decrypt"], key_arn, None
    ), (
        f"the audited grant reads operations={params.get('operations')!r} "
        f"keyId-is-volume-key={params.get('keyId') == key_arn!r} errorCode={record.get('errorCode')!r}"
    )
    assert params.get("retiringPrincipal") == f"ec2.{ctx.region}.amazonaws.com", (
        f"the grant's retiring principal is {params.get('retiringPrincipal')!r}, expected EC2's"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
