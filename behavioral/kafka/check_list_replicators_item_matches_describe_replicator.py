"""list-replicators-item-matches-describe-replicator."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-replicators-item-matches-describe-replicator"
GROUP = "representation"
SERVICES = ["kafka"]

_CLUSTER_UP_S = 1200.0
_REPLICATOR_UP_S = 1500.0
_GONE_S = 1500.0
_IAM_PORT = 9098
_SHARED_FIELDS = (
    "CreationTime", "CurrentVersion", "IsReplicatorReference", "ReplicatorArn",
    "ReplicatorName", "ReplicatorState",
)
_ROLE_ACTIONS = [
    "kafka-cluster:Connect", "kafka-cluster:DescribeCluster", "kafka-cluster:AlterCluster",
    "kafka-cluster:DescribeClusterDynamicConfiguration", "kafka-cluster:DescribeTopic",
    "kafka-cluster:CreateTopic", "kafka-cluster:AlterTopic", "kafka-cluster:ReadData",
    "kafka-cluster:WriteData", "kafka-cluster:WriteDataIdempotently",
    "kafka-cluster:DescribeTopicDynamicConfiguration",
    "kafka-cluster:AlterTopicDynamicConfiguration", "kafka-cluster:DescribeGroup",
    "kafka-cluster:AlterGroup",
]


def _cap(ctx, want_s: float) -> float:
    """want_s, held under what the runner has left so a wait fails with its own message."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 15.0))


def _until(read, ok, budget_s: float, what: str):
    """Read until ok(value); back off from 2 s to 20 s; raise with the last value at the deadline."""
    end = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _cluster_state(msk, arn: str) -> str:
    try:
        return msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
    except ClientError as exc:
        if _code(exc) == "NotFoundException":
            return "ABSENT"
        raise


def _replicator_state(msk, arn: str) -> str:
    try:
        return msk.describe_replicator(ReplicatorArn=arn)["ReplicatorState"]
    except ClientError as exc:
        if _code(exc) == "NotFoundException":
            return "ABSENT"
        raise


def _own_group(ctx, ec2, vpc_id: str) -> str:
    """A security group whose members reach each other on the IAM listener port, and its teardown."""
    name = ctx.unique_name("sim2real-rlist-sg-")
    group_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real replicator and serverless broker traffic",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]

    def _drop(gid=group_id):
        # Broker and replicator interfaces in the group are released after their owners are gone.
        _until(lambda: ec2.describe_network_interfaces(
                   Filters=[{"Name": "group-id", "Values": [gid]}])["NetworkInterfaces"],
               lambda enis: enis == [], _GONE_S, f"interfaces leaving group {gid}")
        try:
            ec2.delete_security_group(GroupId=gid)
        except ClientError as exc:
            if _code(exc) != "InvalidGroup.NotFound":
                raise

    ctx.on_cleanup(_drop)
    ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _IAM_PORT, "ToPort": _IAM_PORT,
                        "UserIdGroupPairs": [{"GroupId": group_id}]}],
    )
    return group_id


def _execution_role(ctx, iam, cluster_names: list[str]) -> str:
    """A role MSK assumes, allowed the cluster, topic and group actions on the two named clusters."""
    name = ctx.unique_name("sim2real-rlist-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "kafka.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    partition = arn.split(":")[1]

    def _drop(role=name):
        for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName="own-pair"),
                     lambda: iam.delete_role(RoleName=role)):
            try:
                undo()
            except ClientError as exc:
                if _code(exc) != "NoSuchEntity":
                    raise

    ctx.on_cleanup(_drop)
    scoped = [f"arn:{partition}:kafka:{ctx.region}:{ctx.account}:{kind}/{cluster}/*"
              for cluster in cluster_names for kind in ("cluster", "topic", "group")]
    iam.put_role_policy(RoleName=name, PolicyName="own-pair", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ROLE_ACTIONS, "Resource": scoped}]}))
    return arn


def _serverless_cluster(ctx, msk, name: str, subnets: list[str], group_id: str) -> str:
    arn = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={"VpcConfigs": [{"SubnetIds": subnets, "SecurityGroupIds": [group_id]}],
                    "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}}},
        Tags={"sim2real": CHECK},
    )["ClusterArn"]

    def _drop(a=arn):
        state = _until(lambda: _cluster_state(msk, a),
                       lambda s: s in ("ACTIVE", "FAILED", "DELETING", "ABSENT"),
                       _CLUSTER_UP_S, f"cluster {a} settling before its delete")
        if state in ("ACTIVE", "FAILED"):
            try:
                msk.delete_cluster(ClusterArn=a)
            except ClientError as exc:
                if _code(exc) != "NotFoundException":
                    raise
        _until(lambda: _cluster_state(msk, a), lambda s: s == "ABSENT", _GONE_S,
               f"cluster {a} gone")

    ctx.on_cleanup(_drop)
    return arn


def _listed(msk, name: str) -> list[dict]:
    """Every ListReplicators summary, across pages, for the replicator called exactly name."""
    found, token = [], None
    for _ in range(20):
        kw = {"NextToken": token} if token else {}
        page = msk.list_replicators(ReplicatorNameFilter=name, MaxResults=10, **kw)
        found.extend(r for r in page["Replicators"] if r["ReplicatorName"] == name)
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"ListReplicators for {name!r} kept issuing tokens past 20 pages")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A RUNNING replicator's ListReplicators summary carries the same identity, version, state and
    creation time DescribeReplicator reports, and the same cluster aliases, until it is deleted.

    Reference: https://docs.aws.amazon.com/MSK/2.0/APIReference/v1-replicators.html
    """
    msk, ec2, iam = ctx.client("kafka"), ctx.client("ec2"), ctx.client("iam")
    net = ctx.network()
    zones = net.availability_zones[:3]
    assert len(zones) >= 2, f"the network spans {len(zones)} zone(s); a serverless cluster needs 2"
    subnets = [net.subnets[z] for z in zones]
    group_id = _own_group(ctx, ec2, net.vpc_id)

    source_name = ctx.unique_name("sim2real-rlist-src-")
    target_name = ctx.unique_name("sim2real-rlist-tgt-")
    # The role exists before the clusters, whose builds cover its propagation.
    role_arn = _execution_role(ctx, iam, [source_name, target_name])
    source = _serverless_cluster(ctx, msk, source_name, subnets, group_id)
    target = _serverless_cluster(ctx, msk, target_name, subnets, group_id)
    for arn in (source, target):
        state = _until(lambda a=arn: _cluster_state(msk, a), lambda s: s in ("ACTIVE", "FAILED"),
                       _cap(ctx, _CLUSTER_UP_S), f"cluster {arn} settling")
        assert state == "ACTIVE", f"a serverless cluster settled {state!r}, expected ACTIVE"

    name = ctx.unique_name("sim2real-rlist-")
    network = {"SubnetIds": subnets, "SecurityGroupIds": [group_id]}
    created = msk.create_replicator(
        ReplicatorName=name,
        Description="sim2real list and describe agreement",
        ServiceExecutionRoleArn=role_arn,
        KafkaClusters=[{"AmazonMskCluster": {"MskClusterArn": source}, "VpcConfig": network},
                       {"AmazonMskCluster": {"MskClusterArn": target}, "VpcConfig": network}],
        ReplicationInfoList=[{
            "SourceKafkaClusterArn": source, "TargetKafkaClusterArn": target,
            "TargetCompressionType": "NONE",
            "TopicReplication": {"TopicsToReplicate": ["sim2real-ledger-.*"],
                                 "CopyTopicConfigurations": True,
                                 "CopyAccessControlListsForTopics": False,
                                 "DetectAndCopyNewTopics": False},
            "ConsumerGroupReplication": {"ConsumerGroupsToReplicate": ["sim2real-ledger-.*"],
                                         "DetectAndCopyNewConsumerGroups": False,
                                         "SynchroniseConsumerGroupOffsets": False}}],
        Tags={"sim2real": CHECK},
    )
    replicator = created["ReplicatorArn"]

    def _drop_replicator(a=replicator):
        state = _until(lambda: _replicator_state(msk, a), lambda s: s != "CREATING",
                       _REPLICATOR_UP_S, f"replicator {a} leaving CREATING before its delete")
        if state not in ("DELETING", "ABSENT"):
            try:
                msk.delete_replicator(ReplicatorArn=a)
            except ClientError as exc:
                if _code(exc) != "NotFoundException":
                    raise
        _until(lambda: _replicator_state(msk, a), lambda s: s == "ABSENT", _GONE_S,
               f"replicator {a} gone")

    ctx.on_cleanup(_drop_replicator)
    arn_form = (rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:"
                rf"replicator/{re.escape(name)}/[0-9a-z-]+")
    assert re.fullmatch(arn_form, replicator), f"CreateReplicator ARN has an unexpected form: {replicator!r}"

    state = _until(lambda: _replicator_state(msk, replicator), lambda s: s in ("RUNNING", "FAILED"),
                   _cap(ctx, _REPLICATOR_UP_S), f"replicator {name} settling")
    assert state == "RUNNING", f"the replicator settled {state!r}, expected RUNNING"

    described = msk.describe_replicator(ReplicatorArn=replicator)
    summaries = _until(lambda: _listed(msk, name),
                       lambda items: len(items) == 1 and items[0]["ReplicatorState"] == "RUNNING",
                       _cap(ctx, 300.0), f"ListReplicators showing {name} RUNNING")
    item = summaries[0]
    assert item["ReplicatorArn"] == replicator, "ListReplicators named another replicator's ARN"
    for side, body in (("ListReplicators summary", item), ("DescribeReplicator", described)):
        absent = [k for k in _SHARED_FIELDS if k not in body]
        assert not absent, f"{side} omits {absent}"
    got = {k: item[k] for k in _SHARED_FIELDS}
    want = {k: described[k] for k in _SHARED_FIELDS}
    assert got == want, f"ListReplicators summary {got!r} differs from DescribeReplicator {want!r}"
    assert want["ReplicatorName"] == name, f"DescribeReplicator ReplicatorName {want['ReplicatorName']!r}"
    assert isinstance(want["CreationTime"], datetime) and want["CreationTime"].tzinfo is not None, (
        f"CreationTime {want['CreationTime']!r} is not a zoned timestamp"
    )
    assert isinstance(want["CurrentVersion"], str) and want["CurrentVersion"], (
        f"CurrentVersion {want['CurrentVersion']!r} is not a non-empty string"
    )
    assert want["IsReplicatorReference"] is False, (
        f"a replicator created in its own Region reads IsReplicatorReference "
        f"{want['IsReplicatorReference']!r}, expected False"
    )

    listed_clusters = sorted((c["AmazonMskCluster"]["MskClusterArn"], c["KafkaClusterAlias"])
                             for c in item["KafkaClustersSummary"])
    described_clusters = sorted((c["AmazonMskCluster"]["MskClusterArn"], c["KafkaClusterAlias"])
                                for c in described["KafkaClusters"])
    assert [a for a, _ in described_clusters] == sorted([source, target]), (
        f"DescribeReplicator KafkaClusters name {len(described_clusters)} cluster(s), not the pair given"
    )
    assert listed_clusters == described_clusters, (
        f"cluster aliases listed {listed_clusters!r}, described {described_clusters!r}"
    )
    listed_flow = [(r["SourceKafkaClusterAlias"], r["TargetKafkaClusterAlias"])
                   for r in item["ReplicationInfoSummaryList"]]
    described_flow = [(r["SourceKafkaClusterAlias"], r["TargetKafkaClusterAlias"])
                      for r in described["ReplicationInfoList"]]
    alias_arn = {alias: arn for arn, alias in described_clusters}
    assert len(described_flow) == 1, (
        f"DescribeReplicator ReplicationInfoList holds {len(described_flow)} flow(s), not the one sent"
    )
    flow_arns = (alias_arn.get(described_flow[0][0]), alias_arn.get(described_flow[0][1]))
    assert flow_arns == (source, target), (
        "the described flow's source and target aliases do not name the source and target clusters sent"
    )
    assert listed_flow == described_flow, (
        f"replication flow listed {listed_flow!r}, described {described_flow!r}"
    )

    # Once deleted, the summary leaves the listing the describe was compared with.
    msk.delete_replicator(ReplicatorArn=replicator)
    _until(lambda: _replicator_state(msk, replicator), lambda s: s == "ABSENT",
           _cap(ctx, _GONE_S), f"replicator {name} gone after DeleteReplicator")
    remaining = _until(lambda: _listed(msk, name), lambda items: items == [], _cap(ctx, 300.0),
                       f"ListReplicators dropping {name}")
    assert remaining == [], f"ListReplicators still lists {len(remaining)} summary(ies) for {name}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
