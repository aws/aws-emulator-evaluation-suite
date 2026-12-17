"""run-instances-block-device-kms-key-without-encrypted-flag-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-block-device-kms-key-without-encrypted-flag-rejected"
GROUP = "ebs-encryption"
SERVICES = ["ec2"]

_INSTANCE_TYPE = "t3.micro"
_DEPENDENCY_CODE = "InvalidParameterDependency"
_DEPENDENCY_MSG = "The parameter KmsKeyId requires the parameter Encrypted to be set."
_DRY_RUN_CODE = "DryRunOperation"
_DRY_RUN_MSG = "Request would have succeeded, but DryRun flag is set."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _teardown(undo, *gone_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _network(ctx, ec2, label: str) -> str:
    """A VPC and one subnet of the check's own, in a zone that offers the instance type."""
    marks = [{"Key": "sim2real", "Value": label}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone in {ctx.region!r} offers {_INSTANCE_TYPE}: {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.61.0.0/26",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    return subnet_id


def _terminate_and_wait(ec2, instance_ids: list[str]) -> None:
    ec2.terminate_instances(InstanceIds=instance_ids)
    deadline = time.monotonic() + 300
    while True:
        states = {
            i["State"]["Name"]
            for r in ec2.describe_instances(InstanceIds=instance_ids)["Reservations"]
            for i in r["Instances"]
        }
        if states == {"terminated"}:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances still {sorted(states)!r} after termination")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RunInstances block device mapping that names a KmsKeyId with Encrypted omitted or false is
    refused before the dry-run verdict and launches nothing; with Encrypted=true it would launch.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-kmsdep-")
    subnet_id = _network(ctx, ec2, label)

    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this region"
    image = max(images, key=lambda i: i["CreationDate"])
    root = image["RootDeviceName"]
    # A key ARN in this account; the dependency check refuses before the key is ever resolved.
    key_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid5(uuid.NAMESPACE_DNS, label)}"
    token = ctx.unique_name("sim2real-kmsdep-token-")

    def launch(ebs: dict, dry_run: bool, client_token: str | None = None):
        kwargs = {"ClientToken": client_token} if client_token else {}
        return ec2.run_instances(
            ImageId=image["ImageId"],
            InstanceType=_INSTANCE_TYPE,
            MinCount=1,
            MaxCount=1,
            SubnetId=subnet_id,
            DryRun=dry_run,
            BlockDeviceMappings=[{"DeviceName": root, "Ebs": ebs}],
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": label}]},
                {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": label}]},
            ],
            **kwargs,
        )

    launched: list[str] = []
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, launched) if launched else None)

    def subnet_interfaces() -> list[str]:
        return sorted(
            n["NetworkInterfaceId"]
            for page in ec2.get_paginator("describe_network_interfaces").paginate(
                Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
            )
            for n in page["NetworkInterfaces"]
        )

    def await_interfaces(want: list[str]) -> None:
        left = ctx.time_left()
        deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
        while True:
            seen = subnet_interfaces()
            if seen == want:
                return
            if time.monotonic() > deadline:
                raise AssertionError(f"the subnet holds {len(seen)} interface(s), wanted {len(want)}")
            time.sleep(2)

    # Every launched instance holds a primary interface in its subnet, so the subnet's interface
    # list is a second observable; an interface created here first proves that read sees one.
    probe_eni = ec2.create_network_interface(
        SubnetId=subnet_id,
        TagSpecifications=[
            {"ResourceType": "network-interface", "Tags": [{"Key": "sim2real", "Value": label}]}
        ],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_network_interface(NetworkInterfaceId=probe_eni),
            "InvalidNetworkInterfaceID.NotFound",
        )
    )
    await_interfaces([probe_eni])
    ec2.delete_network_interface(NetworkInterfaceId=probe_eni)
    await_interfaces([])

    plain = _refusal(lambda: launch({"VolumeSize": 8}, True))
    assert plain == (_DRY_RUN_CODE, _DRY_RUN_MSG), f"an unencrypted mapping's dry run gave {plain!r}"
    enc = _refusal(lambda: launch({"Encrypted": True}, True))
    assert enc == (_DRY_RUN_CODE, _DRY_RUN_MSG), f"Encrypted=true with the default key gave {enc!r}"

    for label_ebs, ebs in (
        ("Encrypted omitted", {"KmsKeyId": key_arn}),
        ("Encrypted=false", {"KmsKeyId": key_arn, "Encrypted": False}),
    ):
        got = _refusal(lambda ebs=ebs: launch(ebs, True))
        assert got == (_DEPENDENCY_CODE, _DEPENDENCY_MSG), (
            f"{label_ebs}: the dry run answered {got!r} instead of the dependency refusal"
        )

    def real_launch():
        answer = launch({"KmsKeyId": key_arn}, False, token)
        launched.extend(i["InstanceId"] for i in answer.get("Instances", []))
        return answer

    got = _refusal(real_launch)
    assert got == (_DEPENDENCY_CODE, _DEPENDENCY_MSG), f"the launch itself answered {got!r}"

    minted = [
        i["InstanceId"]
        for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "client-token", "Values": [token]}]
        )
        for r in page["Reservations"]
        for i in r["Instances"]
    ]
    assert minted == [], f"the refused launch minted {len(minted)} instance(s)"
    left_behind = subnet_interfaces()
    assert left_behind == [], f"the refused launch left {len(left_behind)} interface(s) in the subnet"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
