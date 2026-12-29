"""tls-plaintext-cluster-without-in-cluster-flag-encrypts-between-brokers."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tls-plaintext-cluster-without-in-cluster-flag-encrypts-between-brokers"
GROUP = "cluster-encryption"
SERVICES = ["kafka"]

_VERSION = "3.9.x"
_SIZE = "kafka.t3.small"
_PLAIN_PORT = 9092
_TLS_PORT = 9094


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


def _state(msk, arn: str) -> str:
    """The cluster's V2 State, or GONE once DescribeClusterV2 answers NotFoundException."""
    try:
        return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "GONE"
        raise


def _listed(msk, name: str) -> list:
    """ARNs of clusters named exactly ``name``, over every ListClustersV2 page."""
    arns, token = [], None
    while True:
        kw = {"ClusterNameFilter": name}
        if token:
            kw["NextToken"] = token
        page = msk.list_clusters_v2(**kw)
        arns += [c["ClusterArn"] for c in page.get("ClusterInfoList", []) if c["ClusterName"] == name]
        token = page.get("NextToken")
        if not token:
            return arns


def _remove_cluster(ctx, msk, arn: str, name: str) -> None:
    """Wait out CREATING (DeleteCluster refuses it), delete, then wait until no read finds it."""
    left = ctx.time_left()
    budget = 2400.0 if left is None else max(1500.0, left)
    _poll(lambda: _state(msk, arn), lambda s: s not in ("CREATING", "UPDATING"), budget,
          "a state DeleteCluster accepts")
    if _state(msk, arn) not in ("GONE", "DELETING"):
        try:
            msk.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    _poll(lambda: _state(msk, arn), lambda s: s == "GONE", budget, "cluster deletion")
    _poll(lambda: _listed(msk, name), lambda a: arn not in a, 300.0, "cluster unlisted")


def _remove_group(ec2, sg_id: str) -> None:
    """Delete the broker security group once no network interface holds it any longer."""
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


def _versions(msk) -> dict:
    out, token = {}, None
    while True:
        page = msk.list_kafka_versions(**({"NextToken": token} if token else {}))
        out.update({v["Version"]: v.get("Status") for v in page.get("KafkaVersions", [])})
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """EncryptionInTransit naming only ClientBroker TLS_PLAINTEXT leaves InCluster at its default,
    true, and the cluster serves both a plaintext (9092) and a TLS (9094) bootstrap string.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-encryption.html
    """
    msk = ctx.client("kafka")
    ec2 = ctx.client("ec2")
    versions = _versions(msk)
    assert versions.get(_VERSION) == "ACTIVE", f"Kafka {_VERSION} status is {versions.get(_VERSION)!r}"
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"two subnets in distinct zones are needed, the network has {subnets!r}"
    name = ctx.unique_name("sim2real-inclus-")

    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real brokers", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg_id: _remove_group(ec2, g))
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
        EncryptionInfo={"EncryptionInTransit": {"ClientBroker": "TLS_PLAINTEXT"}},
        Tags={"sim2real": CHECK},
    )
    arn = made["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _remove_cluster(ctx, msk, a, name))
    cluster_arn = rf"arn:aws[a-z-]*:kafka:[a-z0-9-]+:\d{{12}}:cluster/{re.escape(name)}/[0-9a-f-]+"
    assert re.fullmatch(cluster_arn, arn), f"CreateCluster ClusterArn {arn!r} does not name cluster/{name}/<id>"
    assert made["State"] in ("CREATING", "ACTIVE"), f"CreateCluster answered State {made['State']!r}"

    left = ctx.time_left()
    wait = 1500.0 if left is None else max(300.0, left - 300.0)
    settled = _poll(lambda: _state(msk, arn), lambda s: s not in ("CREATING",), wait, "ACTIVE")
    assert settled == "ACTIVE", f"cluster settled in {settled!r}, not ACTIVE"

    info = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    transit = info["Provisioned"]["EncryptionInfo"]["EncryptionInTransit"]
    assert transit == {"ClientBroker": "TLS_PLAINTEXT", "InCluster": True}, (
        f"EncryptionInTransit read back {transit!r}; expected TLS_PLAINTEXT with InCluster true"
    )
    assert info["Provisioned"]["NumberOfBrokerNodes"] == 2, (
        f"broker count {info['Provisioned']['NumberOfBrokerNodes']!r}"
    )
    assert arn in _listed(msk, name), "ListClustersV2 does not list the new cluster under its name"

    brokers = msk.get_bootstrap_brokers(ClusterArn=arn)
    plain = brokers.get("BootstrapBrokerString", "").split(",")
    tls = brokers.get("BootstrapBrokerStringTls", "").split(",")
    host = re.compile(r"[A-Za-z0-9.-]+:(\d+)")
    plain_ports = sorted(int(m.group(1)) for m in map(host.fullmatch, plain) if m)
    tls_ports = sorted(int(m.group(1)) for m in map(host.fullmatch, tls) if m)
    assert plain_ports == [_PLAIN_PORT, _PLAIN_PORT], (
        f"plaintext bootstrap ports {plain_ports!r} from {len(plain)} entries; expected two on 9092"
    )
    assert tls_ports == [_TLS_PORT, _TLS_PORT], (
        f"TLS bootstrap ports {tls_ports!r} from {len(tls)} entries; expected two on 9094"
    )
    plain_hosts = sorted(h.rsplit(":", 1)[0] for h in plain)
    tls_hosts = sorted(h.rsplit(":", 1)[0] for h in tls)
    assert plain_hosts == tls_hosts, "the plaintext and TLS strings name different broker hosts"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
