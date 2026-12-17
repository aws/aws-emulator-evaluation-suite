"""create-broker-rabbitmq-m7g-8xlarge-storage-size-outside-range-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-broker-rabbitmq-m7g-8xlarge-storage-size-outside-range-rejected"
GROUP = "validation"
SERVICES = ["mq"]

_INSTANCE = "mq.m7g.8xlarge"
_ABOVE_MAX_GB = 401
_BELOW_MIN_GB = 174
_RANGE_GB = (175, 400)


def _storage_refusal(size: int) -> tuple[str, str]:
    """The refusal naming the instance type in its enum spelling and the type's own range."""
    enum_name = _INSTANCE.upper().replace(".", "_")
    return ("BadRequestException",
            f"Instance type [{enum_name}] does not support a configurable storage size value of "
            f"[{size}]. Valid values are between [{_RANGE_GB[0]}] and [{_RANGE_GB[1]}]")


_EXPECTED = {size: _storage_refusal(size) for size in (_ABOVE_MAX_GB, _BELOW_MIN_GB)}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _delete_broker_and_wait(ctx, mq, broker_id: str) -> None:
    """Delete a broker AWS should never have accepted, then poll until DescribeBroker is 404."""
    mq.delete_broker(BrokerId=broker_id)
    deadline = time.monotonic() + _poll_cap(ctx, 1500.0)
    while True:
        try:
            mq.describe_broker(BrokerId=broker_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("an accepted broker was still listed when the cleanup budget ended")
        time.sleep(2)


def _refusal(ctx, mq, request: dict) -> tuple[str, str]:
    """(code, message) of the refused CreateBroker; an acceptance is torn down, then fails."""
    try:
        created = mq.create_broker(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    broker_id = created["BrokerId"]
    ctx.on_cleanup(_teardown(lambda: _delete_broker_and_wait(ctx, mq, broker_id),
                             "NotFoundException"))
    raise AssertionError(f"CreateBroker accepted storageSize {request['StorageSize']} on {_INSTANCE}")


def _own_network(ctx, ec2, name: str) -> tuple[str, str]:
    """A VPC, one subnet and a security group of this check's own, each deleted at the end."""
    tag = [{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]
    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=tag)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    assert zones, "the Region reports no available Availability Zone"
    subnet_tag = [{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": name}]}]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0]["ZoneName"],
        TagSpecifications=subnet_tag,
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    sg_tag = [{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": name}]}]
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real broker storage check", VpcId=vpc_id,
        TagSpecifications=sg_tag,
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id),
                             "InvalidGroup.NotFound"))
    return subnet_id, sg_id


def _offered(mq, engine: str, mode: str, version: str) -> list[str]:
    """Storage types DescribeBrokerInstanceOptions offers for the instance type, mode and version."""
    kinds, token = [], None
    while True:
        page = mq.describe_broker_instance_options(
            EngineType=engine, HostInstanceType=_INSTANCE, **({"NextToken": token} if token else {})
        )
        for option in page.get("BrokerInstanceOptions", []):
            if (mode in option.get("SupportedDeploymentModes", [])
                    and version in option.get("SupportedEngineVersions", [])):
                kinds.append(option.get("StorageType"))
        token = page.get("NextToken")
        if not token:
            return sorted(kinds)


def _brokers_named(mq, name: str) -> list[str]:
    pages = mq.get_paginator("list_brokers").paginate()
    return [b["BrokerId"] for page in pages for b in page.get("BrokerSummaries", [])
            if b.get("BrokerName") == name]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RabbitMQ cluster on mq.m7g.8xlarge takes 175 to 400 GB of storage: with the engine version,
    mode and instance type offered by DescribeBrokerInstanceOptions, CreateBroker refuses 401 GB and
    174 GB, each with its own message, and no broker of that name exists afterwards.
    """
    ec2 = ctx.client("ec2")
    mq = ctx.client("mq")
    name = ctx.unique_name("sim2real-mq-storage-")
    subnet_id, sg_id = _own_network(ctx, ec2, name)

    base = {
        "BrokerName": name,
        "EngineType": "RABBITMQ",
        "EngineVersion": "4.2",
        "DeploymentMode": "CLUSTER_MULTI_AZ",
        "HostInstanceType": _INSTANCE,
        "PubliclyAccessible": False,
        "AutoMinorVersionUpgrade": True,
        "SubnetIds": [subnet_id],
        "SecurityGroups": [sg_id],
        "Users": [{"Username": "brokeradmin", "Password": "Pw" + secrets.token_hex(10)}],
        "Tags": {"sim2real": name},
    }
    offered = _offered(mq, base["EngineType"], base["DeploymentMode"], base["EngineVersion"])
    assert offered == ["ebs"],f"storage types offered for the base request: {offered!r}"

    got = {size: _refusal(ctx, mq, {**base, "StorageSize": size}) for size in _EXPECTED}
    assert got == _EXPECTED, f"refusals by storage size {got!r}, expected {_EXPECTED!r}"
    assert got[_ABOVE_MAX_GB] != got[_BELOW_MIN_GB], "both bounds refused with one message"

    listed = _brokers_named(mq, name)
    assert listed == [], f"{len(listed)} broker(s) named after the refused requests exist"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
