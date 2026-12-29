"""update-security-in-cluster-encryption-change-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-security-in-cluster-encryption-change-rejected"
GROUP = "cluster-encryption"
SERVICES = ["kafka"]

_VERSION = "3.9.x"
_SIZE = "kafka.t3.small"


def _poll(read, done, budget_s: float, what: str):
    """Re-read until ``done(value)``; reads first, then backs off from 2 s up to 30 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f} s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _answer(call):
    """("OK", operation ARN) when ``call()`` is accepted, else the refusal's (code, message)."""
    try:
        return "OK", call().get("ClusterOperationArn")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _state(msk, arn: str) -> str:
    """The cluster's V2 State, or GONE once DescribeClusterV2 answers NotFoundException."""
    try:
        return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


def _operations(msk, arn: str) -> list:
    """Every operation ListClusterOperationsV2 reports for the cluster, over all pages."""
    ops, token = [], None
    while True:
        page = msk.list_cluster_operations_v2(ClusterArn=arn, **({"NextToken": token} if token else {}))
        ops += page.get("ClusterOperationInfoList", [])
        token = page.get("NextToken")
        if not token:
            return ops


def _clusters_named(msk, name: str) -> list:
    arns, token = [], None
    while True:
        kw = {"ClusterNameFilter": name, **({"NextToken": token} if token else {})}
        page = msk.list_clusters_v2(**kw)
        arns += [c["ClusterArn"] for c in page.get("ClusterInfoList", []) if c["ClusterName"] == name]
        token = page.get("NextToken")
        if not token:
            return arns


def _teardown_cluster(ctx, msk, arn: str, name: str) -> None:
    """Wait out CREATING or UPDATING, delete, then wait until neither read finds the cluster."""
    left = ctx.time_left()
    budget = 2400.0 if left is None else max(1500.0, left)
    _poll(lambda: _state(msk, arn), lambda s: s not in ("CREATING", "UPDATING"), budget,
          "a deletable state")
    if _state(msk, arn) not in ("GONE", "DELETING"):
        try:
            msk.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _poll(lambda: _state(msk, arn), lambda s: s == "GONE", budget, "cluster deletion")
    _poll(lambda: _clusters_named(msk, name), lambda a: arn not in a, 300.0, "cluster unlisted")


def _teardown_group(ec2, sg_id: str) -> None:
    """Delete the broker security group once no network interface uses it."""
    _poll(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [sg_id]}])["NetworkInterfaces"],
        lambda enis: not enis, 900.0, "broker interfaces released",
    )
    try:
        ec2.delete_security_group(GroupId=sg_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateSecurity refuses any InCluster value with BadRequestException, starting no operation,
    while changing only ClientBroker completes and leaves in-cluster encryption on.
    """
    msk = ctx.client("kafka")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"two subnets in distinct zones are needed, the network has {subnets!r}"
    name = ctx.unique_name("sim2real-secupd-")

    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real brokers", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg_id: _teardown_group(ec2, g))
    assert re.fullmatch(r"sg-[0-9a-f]+", sg_id), f"CreateSecurityGroup GroupId {sg_id!r} is not sg-<hex>"

    made = msk.create_cluster(
        ClusterName=name,
        KafkaVersion=_VERSION,
        NumberOfBrokerNodes=2,
        BrokerNodeGroupInfo={
            "InstanceType": _SIZE,
            "ClientSubnets": subnets,
            "SecurityGroups": [sg_id],
            "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
        },
        Tags={"sim2real": CHECK},
    )
    arn = made["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _teardown_cluster(ctx, msk, a, name))
    prefix = r"arn:aws[a-z-]*:kafka:[a-z0-9-]+:\d{12}:"
    assert re.fullmatch(rf"{prefix}cluster/{re.escape(name)}/[0-9a-f-]+", arn), (
        f"CreateCluster ClusterArn {arn!r} does not name cluster/{name}/<id>"
    )

    left = ctx.time_left()
    wait = 1500.0 if left is None else max(300.0, left - 600.0)
    settled = _poll(lambda: _state(msk, arn), lambda s: s != "CREATING", wait, "ACTIVE")
    assert settled == "ACTIVE", f"cluster settled in {settled!r}, not ACTIVE"
    before = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    version = before["CurrentVersion"]
    transit = before["Provisioned"]["EncryptionInfo"]["EncryptionInTransit"]
    assert transit == {"ClientBroker": "TLS", "InCluster": True}, f"new cluster reads {transit!r}"
    ops_before = {o["OperationArn"] for o in _operations(msk, arn)}

    def update(transit_info: dict):
        return msk.update_security(
            ClusterArn=arn, CurrentVersion=version,
            EncryptionInfo={"EncryptionInTransit": transit_info},
        )

    refusal = (
        "BadRequestException",
        "Updating the inter-broker encryption setting on your cluster is not currently supported.",
    )
    off = _answer(lambda: update({"ClientBroker": "TLS", "InCluster": False}))
    assert off == refusal, f"InCluster false: expected {refusal!r}, got {off!r}"
    # Naming InCluster at all is refused, even with the value the cluster already has.
    same = _answer(lambda: update({"ClientBroker": "TLS", "InCluster": True}))
    assert same == refusal, f"InCluster true (unchanged): expected {refusal!r}, got {same!r}"

    unchanged = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    seen = unchanged["Provisioned"]["EncryptionInfo"]["EncryptionInTransit"]
    assert seen == transit, f"refused updates changed EncryptionInTransit to {seen!r}"
    assert unchanged["CurrentVersion"] == version, "a refused update advanced the cluster version"
    started = {o["OperationArn"] for o in _operations(msk, arn)} - ops_before
    assert not started, f"refused updates started {len(started)} cluster operation(s)"

    # Legal neighbour: the client-broker setting alone may change, and in-cluster stays on.
    kind, op_arn = _answer(lambda: update({"ClientBroker": "TLS_PLAINTEXT"}))
    assert kind == "OK", f"ClientBroker-only update refused: {(kind, op_arn)!r}"
    assert isinstance(op_arn, str) and re.fullmatch(
        rf"{prefix}cluster-operation/{re.escape(name)}/[0-9a-f/-]+", op_arn
    ), f"UpdateSecurity ClusterOperationArn {op_arn!r} does not name cluster-operation/{name}/<id>"
    left = ctx.time_left()
    wait = 1500.0 if left is None else max(300.0, left - 600.0)
    op = _poll(
        lambda: msk.describe_cluster_operation_v2(ClusterOperationArn=op_arn)["ClusterOperationInfo"],
        lambda o: o["OperationState"] in ("UPDATE_COMPLETE", "UPDATE_FAILED"), wait,
        "the security update's end",
    )
    assert op["OperationState"] == "UPDATE_COMPLETE", f"security update ended {op['OperationState']!r}"
    _poll(lambda: _state(msk, arn), lambda s: s != "UPDATING", wait, "cluster leaves UPDATING")
    final = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    got = final["Provisioned"]["EncryptionInfo"]["EncryptionInTransit"]
    assert got == {"ClientBroker": "TLS_PLAINTEXT", "InCluster": True}, (
        f"after the client-broker update EncryptionInTransit reads {got!r}"
    )
    assert final["State"] == "ACTIVE", f"cluster reads {final['State']!r} after the update"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
