"""launch-naming-a-deleted-key-pair-rejected-while-its-instance-keeps-the-key."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_ssh_private_key,
)

from behavioral_harness import tags

CHECK = "launch-naming-a-deleted-key-pair-rejected-while-its-instance-keeps-the-key"
GROUP = "key-pairs"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_DRY_RUN_TEXT = "Request would have succeeded, but DryRun flag is set."


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, it returned {answer!r}")


def _sha256_fingerprint(openssh_line: bytes) -> str:
    """Base64 SHA-256 of the SSH wire blob in an ``ssh-ed25519 <blob>`` line."""
    blob = base64.b64decode(openssh_line.split()[1])
    return base64.b64encode(hashlib.sha256(blob).digest()).decode()


def _al2023_image(ec2):
    """Newest Amazon-owned Amazon Linux 2023 x86_64 AMI in the region."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet_for_type(ec2, net):
    """A subnet of the run network in an available zone that offers the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    zones = [z for z in net.availability_zones if z in offered and z in up]
    assert zones, f"no available zone of the network offers {_TYPE}; offered in {sorted(offered)!r}"
    return net.subnets[zones[0]]


def _key_ids(ec2, name):
    rows = ec2.describe_key_pairs(Filters=[{"Name": "key-name", "Values": [name]}])["KeyPairs"]
    return [r["KeyPairId"] for r in rows]


def _until(read, done, what, budget_s):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _delete_key(ec2, name):
    try:
        ec2.delete_key_pair(KeyName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
            raise


def _instance(ec2, instance_id):
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _terminate(ec2, instance_id):
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _until(
        lambda: _instance(ec2, instance_id)["State"]["Name"],
        lambda s: s == "terminated",
        "termination",
        600,
    )


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """DeleteKeyPair removes only EC2's stored public key: a launch naming it is then refused as not
    found while the instance launched with it still reports the key, and the held private key's
    public half re-imports under the name with the same fingerprint, after which that launch passes.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/delete-key-pair.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-kept-key-")
    key_tags = [{"ResourceType": "key-pair", "Tags": [{"Key": "sim2real", "Value": CHECK}]}]

    created = ec2.create_key_pair(KeyName=name, KeyType="ed25519", TagSpecifications=key_tags)
    ctx.on_cleanup(lambda n=name: _delete_key(ec2, n))
    first_id = created["KeyPairId"]
    assert re.fullmatch(r"key-[0-9a-f]{17}", first_id), f"KeyPairId has an unexpected form: {first_id!r}"
    held = load_ssh_private_key(created["KeyMaterial"].encode(), password=None)
    public_line = held.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    fingerprint = _sha256_fingerprint(public_line)
    assert created["KeyFingerprint"] == fingerprint, (
        f"created fingerprint {created['KeyFingerprint']!r}, the held key's SHA-256 is {fingerprint!r}"
    )

    subnet = _subnet_for_type(ec2, ctx.network())
    image = _al2023_image(ec2)
    marks = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]

    def launch(dry_run):
        return ec2.run_instances(
            ImageId=image,
            InstanceType=_TYPE,
            MinCount=1,
            MaxCount=1,
            KeyName=name,
            DryRun=dry_run,
            NetworkInterfaces=[
                {"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": False}
            ],
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": marks},
                {"ResourceType": "volume", "Tags": marks},
            ],
        )

    instance_id = launch(False)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, iid))
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id has an unexpected form: {instance_id!r}"

    deleted = ec2.delete_key_pair(KeyName=name)
    assert deleted.get("Return") is True, f"DeleteKeyPair answered Return={deleted.get('Return')!r}"
    assert deleted.get("KeyPairId") == first_id, (
        f"DeleteKeyPair named KeyPairId {deleted.get('KeyPairId')!r}, not the created key's"
    )
    _until(lambda: _key_ids(ec2, name), lambda ids: ids == [], "the key pair unlisting", 60)
    gone = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[name]))
    assert gone == (
        "InvalidKeyPair.NotFound",
        f"The key pair '{name}' does not exist",
    ), f"describing the deleted key pair answered {gone!r}"

    refused = _refusal(lambda: launch(True))
    assert refused == (
        "InvalidKeyPair.NotFound",
        f"The key pair '{name}' does not exist",
    ), f"a launch naming the deleted key pair answered {refused!r}"

    kept = _instance(ec2, instance_id)
    assert kept.get("KeyName") == name, (
        f"the instance launched with the key now reports KeyName {kept.get('KeyName')!r}, sent {name!r}"
    )
    assert kept["State"]["Name"] not in ("shutting-down", "terminated"), (
        f"deleting the key pair moved its instance to {kept['State']!r}"
    )

    imported = ec2.import_key_pair(
        KeyName=name, PublicKeyMaterial=public_line, TagSpecifications=key_tags
    )
    second_id = imported["KeyPairId"]
    assert re.fullmatch(r"key-[0-9a-f]{17}", second_id), f"imported KeyPairId has an unexpected form: {second_id!r}"
    assert second_id != first_id, "the re-import reused the deleted key pair's KeyPairId"
    assert imported["KeyFingerprint"] == fingerprint, (
        f"the re-imported public half has fingerprint {imported['KeyFingerprint']!r}, "
        f"the deleted key had {fingerprint!r}"
    )
    _until(lambda: _key_ids(ec2, name), lambda ids: ids == [second_id], "the re-import listing", 60)

    restored = _refusal(lambda: launch(True))
    assert restored == ("DryRunOperation", _DRY_RUN_TEXT), (
        f"the launch naming the re-imported key pair answered {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
