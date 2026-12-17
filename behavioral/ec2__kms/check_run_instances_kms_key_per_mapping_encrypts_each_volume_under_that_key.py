"""run-instances-kms-key-per-mapping-encrypts-each-volume-under-that-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-kms-key-per-mapping-encrypts-each-volume-under-that-key"
GROUP = "instance-launch"
SERVICES = ["ec2", "kms"]

_TYPE = "t3.micro"
_CIDR = "10.83.0.0/16"
_SUBNET_CIDR = "10.83.4.0/24"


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


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _make_key(ctx, kms, label: str) -> str:
    """A symmetric key of the check's own, scheduled for deletion as the last cleanup."""
    meta = kms.create_key(
        Description=f"sim2real {label}",
        Tags=[{"TagKey": "sim2real", "TagValue": label}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}",
        meta["Arn"],
    ), f"CreateKey returned an ARN of an unexpected form: {meta['Arn']!r}"
    return meta["Arn"]


def _usable_zone(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _subnet(ctx, ec2, name: str) -> str:
    """An isolated VPC and subnet of the check's own: no gateway, no public address."""
    tag = [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]
    vpc = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_vpc(VpcId=vpc)))
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock=_SUBNET_CIDR,
        AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_subnet(SubnetId=subnet)))
    return subnet


def _amazon_linux_image(ec2) -> dict:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "root-device-type", "Values": ["ebs"]},
        ],
    )["Images"]
    assert images, "DescribeImages found no Amazon-owned AL2023 x86_64 image"
    return max(images, key=lambda i: i["CreationDate"])


def _describe_instance(ec2, instance_id: str):
    """The instance, or None while a fresh id is not yet visible to DescribeInstances."""
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0] if found else None


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until(
        lambda: _describe_instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] == "terminated",
        600,
        "the instance terminated",
    )


def _delete_when_free(delete, budget_s: float = 240.0) -> None:
    """Retry a network delete while a just-terminated instance still holds its interface."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("InvalidVpcID.NotFound", "InvalidSubnetID.NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    delete()


def _volumes_gone(ec2, name: str) -> None:
    """Delete every volume carrying this check's tag, then wait until none is left."""
    filters = [{"Name": "tag:sim2real", "Values": [name]}]
    for vol in ec2.describe_volumes(Filters=filters)["Volumes"]:
        if vol["State"] in ("available", "error"):
            try:
                ec2.delete_volume(VolumeId=vol["VolumeId"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
                    raise
    _until(
        lambda: [v["VolumeId"] for v in ec2.describe_volumes(Filters=filters)["Volumes"]
                 if v["State"] != "deleted"],
        lambda left: not left,
        300,
        "every tagged volume deleted",
    )


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A KmsKeyId in a RunInstances block device mapping encrypts that volume under the named key,
    while an encrypted mapping that names none uses the default EBS key; each named key holds a
    Decrypt grant constrained to the encryption context of the volume it encrypts.
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-xsvc-rikms-")

    root_key = _make_key(ctx, kms, name)
    data_key = _make_key(ctx, kms, name)
    subnet = _subnet(ctx, ec2, name)
    image = _amazon_linux_image(ec2)
    root_dev = image["RootDeviceName"]

    # Registered before the launch so LIFO deletes the volumes after the instance is gone,
    # and the keys are scheduled for deletion only after that.
    ctx.on_cleanup(lambda: _volumes_gone(ec2, name))

    tag = [{"Key": "sim2real", "Value": name}]
    launched = ec2.run_instances(
        ImageId=image["ImageId"],
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet,
        BlockDeviceMappings=[
            {"DeviceName": root_dev,
             "Ebs": {"Encrypted": True, "KmsKeyId": root_key.split("/")[-1],
                     "DeleteOnTermination": True}},
            {"DeviceName": "/dev/sdf",
             "Ebs": {"VolumeSize": 1, "VolumeType": "gp3", "Encrypted": True,
                     "KmsKeyId": data_key, "DeleteOnTermination": True}},
            {"DeviceName": "/dev/sdg",
             "Ebs": {"VolumeSize": 1, "VolumeType": "gp3", "Encrypted": True,
                     "DeleteOnTermination": True}},
        ],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tag},
            {"ResourceType": "volume", "Tags": tag},
        ],
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id shape: {instance_id!r}"

    instance = _until(
        lambda: _describe_instance(ec2, instance_id),
        lambda i: i is not None and i["State"]["Name"] in ("running", "terminated", "stopped"),
        600,
        "the instance leaving pending",
    )
    assert instance["State"]["Name"] == "running", (
        f"the instance ended {instance['State']!r}, reason {instance.get('StateReason')!r}"
    )
    by_device = {m["DeviceName"]: m["Ebs"]["VolumeId"] for m in instance["BlockDeviceMappings"]}
    assert set(by_device) == {root_dev, "/dev/sdf", "/dev/sdg"}, (
        f"the instance reports mappings {sorted(by_device)!r}"
    )
    for dev, vol_id in by_device.items():
        assert re.fullmatch(r"vol-[0-9a-f]{8,17}", vol_id), f"{dev} volume id shape: {vol_id!r}"

    vols = {
        v["VolumeId"]: v
        for v in ec2.describe_volumes(VolumeIds=list(by_device.values()))["Volumes"]
    }
    root = vols[by_device[root_dev]]
    data = vols[by_device["/dev/sdf"]]
    plain = vols[by_device["/dev/sdg"]]
    for dev, vol in ((root_dev, root), ("/dev/sdf", data), ("/dev/sdg", plain)):
        assert vol["Encrypted"] is True, f"{dev} volume is not encrypted: {vol!r}"
    assert root.get("KmsKeyId") == root_key, (
        f"root volume named its key by id; expected the key ARN {root_key!r}, "
        f"got {root.get('KmsKeyId')!r}"
    )
    assert data.get("KmsKeyId") == data_key, (
        f"/dev/sdf expected key {data_key!r}, got {data.get('KmsKeyId')!r}"
    )

    default_ref = ec2.get_ebs_default_kms_key_id()["KmsKeyId"]
    default_arn = kms.describe_key(KeyId=default_ref)["KeyMetadata"]["Arn"]
    assert plain.get("KmsKeyId") == default_arn, (
        f"/dev/sdg named no key, so expected the default EBS key {default_arn!r}, "
        f"got {plain.get('KmsKeyId')!r}"
    )
    assert plain["KmsKeyId"] not in (root_key, data_key), (
        "the mapping that named no key took a key named by another mapping"
    )

    def volume_grant(grant: dict, vol_id: str) -> bool:
        context = (grant.get("Constraints") or {}).get("EncryptionContextSubset") or {}
        return "Decrypt" in grant.get("Operations", []) and context.get("aws:ebs:id") == vol_id

    for key_arn, vol_id in ((root_key, root["VolumeId"]), (data_key, data["VolumeId"])):
        grants = _until(
            lambda k=key_arn: [
                g for page in kms.get_paginator("list_grants").paginate(KeyId=k)
                for g in page["Grants"]
            ],
            lambda gs, v=vol_id: any(volume_grant(g, v) for g in gs),
            120,
            "a Decrypt grant on the key constrained to its volume's aws:ebs:id context",
        )
        assert all(g["KeyId"] == key_arn for g in grants), (
            f"ListGrants on one key listed grants of another: {[g['KeyId'] for g in grants]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
