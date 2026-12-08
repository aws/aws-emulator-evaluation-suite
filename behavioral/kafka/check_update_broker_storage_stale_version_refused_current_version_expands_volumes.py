"""update-broker-storage-stale-version-refused-current-version-expands-volumes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-broker-storage-stale-version-refused-current-version-expands-volumes"
GROUP = "broker-storage"
SERVICES = ["kafka"]

_KAFKA_VERSION = "3.9.x"
_BROKER_TYPE = "kafka.t3.small"
_START_GIB = 1
# The developer guide requires a whole-number target above 100 GiB per broker.
_TARGET_GIB = 101
_INVALID_PARAMS = "One or more of the parameters are not valid."
_SETTLING = {"CREATING", "UPDATING", "REBOOTING_BROKER", "HEALING", "MAINTENANCE"}


def _wait_s(ctx, cap_s, floor_s):
    """A wait bound: cap_s, cut to the runner's remaining time, never below floor_s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 15.0))


def _backoff(pause_s):
    """Sleep pause_s and return the next pause: doubling from 2 s, at most 60 s."""
    time.sleep(pause_s)
    return min(pause_s * 2, 60.0)


def _refused(fn):
    """Return (Error.Code, Error.Message) of the refusal fn() must raise; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was accepted but should have been refused: {result!r}")


def _tagged(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _drop_network_piece(ec2, ctx, vpc_id, op, **ident):
    """Wait until the VPC holds no network interface, then delete one network resource once."""
    deadline, pause = time.monotonic() + _wait_s(ctx, 1200.0, 600.0), 2.0
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )["NetworkInterfaces"]
        if not enis:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(enis)} network interface(s) still in the VPC; {op} not attempted")
        pause = _backoff(pause)
    try:
        getattr(ec2, op)(**ident)
    except ClientError as exc:
        gone = {"InvalidVpcID.NotFound", "InvalidSubnetID.NotFound", "InvalidGroup.NotFound"}
        if exc.response["Error"]["Code"] not in gone:
            raise


def _private_network(ctx, ec2):
    """The check's own VPC with two private subnets in distinct zones and a closed security group."""
    name = ctx.unique_name("sim2real-msk-storage-net-")
    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_network_piece(ec2, ctx, vpc_id, "delete_vpc", VpcId=vpc_id))

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region offers fewer than two available zones: {zones!r}"

    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            AvailabilityZone=zone,
            CidrBlock=f"10.61.{16 * index}.0/20",
            TagSpecifications=_tagged("subnet", f"{name}-{index}"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            lambda sid=subnet_id: _drop_network_piece(ec2, ctx, vpc_id, "delete_subnet", SubnetId=sid)
        )
        subnet_ids.append(subnet_id)

    group_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real brokers, no ingress",
        VpcId=vpc_id,
        TagSpecifications=_tagged("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _drop_network_piece(ec2, ctx, vpc_id, "delete_security_group", GroupId=group_id)
    )
    return subnet_ids, group_id


def _settled(ctx, msk, arn, cap_s, floor_s):
    """Poll DescribeClusterV2 until the cluster is in no transitional state; None once it is gone."""
    deadline, pause = time.monotonic() + _wait_s(ctx, cap_s, floor_s), 2.0
    while True:
        try:
            info = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return None
            raise
        if info["State"] not in _SETTLING:
            return info
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {info['State']!r} when the wait ended")
        pause = _backoff(pause)


def _remove_cluster(ctx, msk, arn):
    """DeleteCluster once the cluster has settled, then wait until DescribeClusterV2 says not found."""
    if _settled(ctx, msk, arn, 2400.0, 900.0) is None:
        return
    try:
        msk.delete_cluster(ClusterArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline, pause = time.monotonic() + _wait_s(ctx, 1500.0, 900.0), 2.0
    while True:
        try:
            state = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {state!r} after DeleteCluster")
        pause = _backoff(pause)


def _volume_gib(info):
    return info["Provisioned"]["BrokerNodeGroupInfo"]["StorageInfo"]["EbsStorageInfo"]["VolumeSize"]


def _operation_arns(msk, arn):
    arns, token = set(), None
    while True:
        page = msk.list_cluster_operations_v2(ClusterArn=arn, **({"NextToken": token} if token else {}))
        arns.update(op["OperationArn"] for op in page.get("ClusterOperationInfoList", []))
        token = page.get("NextToken")
        if not token:
            return arns


@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateBrokerStorage naming a stale cluster version is refused and changes nothing; the same
    request with the current version returns an operation that completes, growing every broker's
    volume and advancing the cluster version.
    """
    ec2 = ctx.client("ec2")
    msk = ctx.client("kafka")
    subnet_ids, group_id = _private_network(ctx, ec2)

    cluster_name = ctx.unique_name("sim2real-msk-storage-")
    created = msk.create_cluster_v2(
        ClusterName=cluster_name,
        Provisioned={
            "KafkaVersion": _KAFKA_VERSION,
            "NumberOfBrokerNodes": 2,
            "BrokerNodeGroupInfo": {
                "InstanceType": _BROKER_TYPE,
                "ClientSubnets": subnet_ids,
                "SecurityGroups": [group_id],
                "StorageInfo": {"EbsStorageInfo": {"VolumeSize": _START_GIB}},
            },
        },
        Tags={"sim2real": CHECK},
    )
    arn = created["ClusterArn"]
    ctx.on_cleanup(lambda: _remove_cluster(ctx, msk, arn))
    arn_form = (
        rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{re.escape(ctx.account)}:cluster/"
        rf"{re.escape(cluster_name)}/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}-[0-9]+"
    )
    assert re.fullmatch(arn_form, arn), f"CreateClusterV2 ClusterArn is not this cluster's ARN: {len(arn)} chars"

    active = _settled(ctx, msk, arn, 2700.0, 120.0)
    assert active is not None and active["State"] == "ACTIVE", (
        f"cluster did not become ACTIVE: {None if active is None else active['State']!r}"
    )
    version = active["CurrentVersion"]
    assert isinstance(version, str) and re.fullmatch(r"[A-Za-z0-9]+", version), (
        f"CurrentVersion is not a non-empty alphanumeric token: {type(version).__name__}"
    )
    assert _volume_gib(active) == _START_GIB, f"volume before the update: {_volume_gib(active)!r}"
    ops_before = _operation_arns(msk, arn)

    target = [{"KafkaBrokerNodeId": "ALL", "VolumeSizeGB": _TARGET_GIB}]
    stale = version + "0"
    refusal = _refused(
        lambda: msk.update_broker_storage(
            ClusterArn=arn, CurrentVersion=stale, TargetBrokerEBSVolumeInfo=target
        )
    )
    assert refusal == ("BadRequestException", _INVALID_PARAMS), f"stale-version update: {refusal!r}"

    unchanged = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    assert (unchanged["State"], unchanged["CurrentVersion"], _volume_gib(unchanged)) == (
        "ACTIVE", version, _START_GIB
    ), (
        "the refused update changed the cluster: state, version and volume are "
        f"{(unchanged['State'], unchanged['CurrentVersion'] == version, _volume_gib(unchanged))!r}"
    )
    ops_after_refusal = _operation_arns(msk, arn)
    assert ops_after_refusal == ops_before, (
        f"the refused update added {len(ops_after_refusal - ops_before)} cluster operation(s)"
    )

    accepted = msk.update_broker_storage(
        ClusterArn=arn, CurrentVersion=version, TargetBrokerEBSVolumeInfo=target
    )
    assert accepted.get("ClusterArn") == arn, "UpdateBrokerStorage echoed a different ClusterArn"
    op_arn = accepted.get("ClusterOperationArn", "")
    op_prefix = arn.replace(":cluster/", ":cluster-operation/", 1) + "/"
    assert op_arn.startswith(op_prefix) and len(op_arn) > len(op_prefix), (
        f"ClusterOperationArn is not an operation of this cluster: {len(op_arn)} chars"
    )

    deadline, pause = time.monotonic() + _wait_s(ctx, 2400.0, 120.0), 2.0
    while True:
        op = msk.describe_cluster_operation_v2(ClusterOperationArn=op_arn)["ClusterOperationInfo"]
        if op.get("OperationState") in ("UPDATE_COMPLETE", "UPDATE_FAILED"):
            break
        assert time.monotonic() < deadline, f"operation still {op.get('OperationState')!r}"
        pause = _backoff(pause)
    assert op["OperationState"] == "UPDATE_COMPLETE", f"operation ended {op['OperationState']!r}"
    assert op.get("ClusterArn") == arn, "the operation names a different cluster"
    targets = op.get("Provisioned", {}).get("TargetClusterInfo", {}).get("BrokerEBSVolumeInfo", [])
    sizes = sorted({v.get("VolumeSizeGB") for v in targets})
    assert sizes == [_TARGET_GIB], f"operation target volume sizes: {sizes!r}"

    final = _settled(ctx, msk, arn, 1200.0, 120.0)
    assert final is not None and final["State"] == "ACTIVE", (
        f"cluster after the update: {None if final is None else final['State']!r}"
    )
    assert _volume_gib(final) == _TARGET_GIB, f"volume after the update: {_volume_gib(final)!r}"
    assert final["CurrentVersion"] != version, "the cluster version did not advance"
    ops_after = _operation_arns(msk, arn)
    assert op_arn in ops_after and ops_after - ops_before == {op_arn}, (
        f"ListClusterOperationsV2 gained {len(ops_after - ops_before)} operation(s); "
        f"the returned one listed: {op_arn in ops_after}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
