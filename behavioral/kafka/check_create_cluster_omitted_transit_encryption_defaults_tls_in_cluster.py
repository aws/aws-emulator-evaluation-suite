"""create-cluster-omitted-transit-encryption-defaults-tls-in-cluster."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-omitted-transit-encryption-defaults-tls-in-cluster"
GROUP = "cluster-encryption"
SERVICES = ["kafka"]

_KAFKA_VERSION = "3.9.x"
_BROKER_TYPE = "kafka.t3.small"
_VPC_CIDR = "10.62.0.0/16"
_SUBNET_CIDRS = ("10.62.1.0/24", "10.62.2.0/24")
_TLS_PORT = 9094


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _cluster_state(msk, arn: str) -> str:
    """The cluster's State, or NOT_FOUND once DescribeCluster no longer resolves it."""
    try:
        return msk.describe_cluster(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "NOT_FOUND"
        raise


def _wait_state(msk, arn: str, done, budget_s: float, what: str, stop=()) -> str:
    """Poll the cluster state until ``done(state)``; raise on a ``stop`` state or on timeout."""
    deadline = time.monotonic() + budget_s
    interval = 2.0
    while True:
        state = _cluster_state(msk, arn)
        if done(state):
            return state
        if state in stop:
            raise AssertionError(f"cluster reached {state!r} while waiting for {what}")
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {what} not reached in {budget_s:.0f}s; state {state!r}")
        time.sleep(interval)
        interval = min(interval * 2, 30.0)


def _delete_cluster(ctx, msk, arn: str) -> None:
    """Let the cluster leave CREATING/UPDATING, delete it and wait until it reads not found."""
    budget = max((ctx.time_left() or 900.0), 1500.0)
    start = time.monotonic()
    state = _wait_state(msk, arn, lambda s: s not in ("CREATING", "UPDATING"), budget * 0.6,
                        "settle before delete")
    if state not in ("NOT_FOUND", "DELETING"):
        try:
            msk.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _wait_state(msk, arn, lambda s: s == "NOT_FOUND",
                max(budget - (time.monotonic() - start), 600.0), "deletion")


def _delete_network(ec2, msk, arn_box: list, vpc_id: str, subnet_ids: list, sg_box: list) -> None:
    """Delete the security group, subnets and VPC, only once the cluster in them is gone."""
    for arn in arn_box:
        state = _cluster_state(msk, arn)
        if state != "NOT_FOUND":
            raise AssertionError(
                f"cluster still present in state {state!r}; network {vpc_id} left in place"
            )
    deadline = time.monotonic() + 900
    interval = 2.0
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["NetworkInterfaces"]
        if not enis:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(enis)} network interface(s) still in {vpc_id}; network left in place"
            )
        time.sleep(interval)
        interval = min(interval * 2, 60.0)
    for sg_id in sg_box:
        _ignore_missing(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                        "InvalidGroup.NotFound")
    for subnet_id in subnet_ids:
        _ignore_missing(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                        "InvalidSubnetID.NotFound")
    _ignore_missing(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")


def _ignore_missing(undo, not_found: str) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != not_found:
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A provisioned cluster created without EncryptionInTransit reports client-broker TLS and
    in-cluster encryption, and serves only a TLS bootstrap broker string.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-encryption.html
    """
    ec2 = ctx.client("ec2")
    msk = ctx.client("kafka")
    name = ctx.unique_name("sim2real-tlsdef-")

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"need two available zones, the Region lists {zones!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=_tag_spec("vpc", name)
    )["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VpcId shape: {vpc_id!r}"
    subnet_ids: list = []
    sg_box: list = []
    arn_box: list = []
    ctx.on_cleanup(lambda: _delete_network(ec2, msk, arn_box, vpc_id, subnet_ids, sg_box))

    for cidr, zone in zip(_SUBNET_CIDRS, zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=_tag_spec("subnet", name),
        )["Subnet"]["SubnetId"]
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"SubnetId shape: {subnet_id!r}"
        subnet_ids.append(subnet_id)

    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real broker group", VpcId=vpc_id,
        TagSpecifications=_tag_spec("security-group", name),
    )["GroupId"]
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"GroupId shape: {sg_id!r}"
    sg_box.append(sg_id)

    created = msk.create_cluster(
        ClusterName=name,
        KafkaVersion=_KAFKA_VERSION,
        NumberOfBrokerNodes=2,
        BrokerNodeGroupInfo={
            "InstanceType": _BROKER_TYPE,
            "ClientSubnets": list(subnet_ids),
            "SecurityGroups": [sg_id],
            "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
        },
        Tags={"sim2real": CHECK},
    )
    arn = created["ClusterArn"]
    arn_box.append(arn)
    ctx.on_cleanup(lambda a=arn: _delete_cluster(ctx, msk, a))
    arn_pattern = (
        rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:\d{{12}}:cluster/"
        rf"{re.escape(name)}/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}-\d+"
    )
    assert re.fullmatch(arn_pattern, arn), f"ClusterArn shape: {arn!r}"
    assert created["ClusterName"] == name, f"ClusterName echoed {created['ClusterName']!r}"
    assert created["State"] in ("CREATING", "ACTIVE"), f"create returned {created['State']!r}"

    _wait_state(msk, arn, lambda s: s == "ACTIVE", max((ctx.time_left() or 2400.0) - 600.0, 300.0),
                "ACTIVE", stop=("FAILED", "NOT_FOUND"))

    info = msk.describe_cluster(ClusterArn=arn)["ClusterInfo"]
    transit = info["EncryptionInfo"]["EncryptionInTransit"]
    assert transit == {"ClientBroker": "TLS", "InCluster": True}, (
        f"DescribeCluster EncryptionInTransit was {transit!r}, expected TLS and InCluster true"
    )
    assert info["NumberOfBrokerNodes"] == 2, f"broker count {info['NumberOfBrokerNodes']!r}"
    assert info["BrokerNodeGroupInfo"]["InstanceType"] == _BROKER_TYPE, (
        f"broker type {info['BrokerNodeGroupInfo']['InstanceType']!r}"
    )

    v2 = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    transit_v2 = v2["Provisioned"]["EncryptionInfo"]["EncryptionInTransit"]
    assert transit_v2 == transit, (
        f"DescribeClusterV2 EncryptionInTransit {transit_v2!r} differs from DescribeCluster"
    )

    brokers = msk.get_bootstrap_brokers(ClusterArn=arn)
    assert "BootstrapBrokerString" not in brokers, (
        f"a plaintext bootstrap string was served: {sorted(brokers)!r}"
    )
    tls_hosts = brokers["BootstrapBrokerStringTls"].split(",")
    assert len(tls_hosts) == 2, f"TLS bootstrap string lists {len(tls_hosts)} hosts, expected 2"
    for host in tls_hosts:
        assert host.endswith(f":{_TLS_PORT}"), f"TLS bootstrap host {host!r} is not on 9094"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
