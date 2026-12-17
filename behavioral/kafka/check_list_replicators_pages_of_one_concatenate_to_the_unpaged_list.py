"""list-replicators-pages-of-one-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-replicators-pages-of-one-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["kafka"]

_BUILD_S = 1200.0
_START_S = 1500.0
_TEARDOWN_S = 1500.0
_BROKER_IAM_PORT = 9098
_MAX_PAGES = 10
_CLUSTER_ACTIONS = [
    "kafka-cluster:Connect", "kafka-cluster:DescribeCluster", "kafka-cluster:AlterCluster",
    "kafka-cluster:DescribeClusterDynamicConfiguration", "kafka-cluster:DescribeTopic",
    "kafka-cluster:CreateTopic", "kafka-cluster:AlterTopic", "kafka-cluster:ReadData",
    "kafka-cluster:WriteData", "kafka-cluster:WriteDataIdempotently",
    "kafka-cluster:DescribeTopicDynamicConfiguration",
    "kafka-cluster:AlterTopicDynamicConfiguration", "kafka-cluster:DescribeGroup",
    "kafka-cluster:AlterGroup",
]


def _room(ctx, wanted_s: float) -> float:
    """wanted_s, trimmed to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 15.0))


def _wait(probe, settled, limit_s: float, label: str):
    """Probe until settled(result), pausing 2 s growing to 20 s; raise naming label on timeout."""
    stop = time.monotonic() + limit_s
    delay = 2.0
    while True:
        result = probe()
        if settled(result):
            return result
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: still {result!r} after {limit_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _err(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _phase(read):
    """The state read() reports, or "MISSING" once it answers NotFoundException."""
    try:
        return read()
    except ClientError as exc:
        if _err(exc) == "NotFoundException":
            return "MISSING"
        raise


def _peer_group(ctx, ec2, vpc_id: str) -> str:
    """A group admitting its own members on the brokers' IAM port; deleted once no interface uses it."""
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rpage-sg-"),
        Description="sim2real replicator paging peers",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]

    def _remove(gid=group_id):
        _wait(lambda: ec2.describe_network_interfaces(
                  Filters=[{"Name": "group-id", "Values": [gid]}])["NetworkInterfaces"],
              lambda found: found == [], _TEARDOWN_S, f"network interfaces released from {gid}")
        try:
            ec2.delete_security_group(GroupId=gid)
        except ClientError as exc:
            if _err(exc) != "InvalidGroup.NotFound":
                raise

    ctx.on_cleanup(_remove)
    ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _BROKER_IAM_PORT,
                        "ToPort": _BROKER_IAM_PORT,
                        "UserIdGroupPairs": [{"GroupId": group_id}]}],
    )
    return group_id


def _service_role(ctx, iam, clusters: list[str]) -> str:
    """The execution role, trusted by MSK for this account and scoped to the check's clusters."""
    role = ctx.unique_name("sim2real-rpage-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "kafka.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _remove(r=role):
        for step in (lambda: iam.delete_role_policy(RoleName=r, PolicyName="replicate"),
                     lambda: iam.delete_role(RoleName=r)):
            try:
                step()
            except ClientError as exc:
                if _err(exc) != "NoSuchEntity":
                    raise

    ctx.on_cleanup(_remove)
    partition = arn.split(":")[1]
    resources = [f"arn:{partition}:kafka:{ctx.region}:{ctx.account}:{kind}/{c}/*"
                 for c in clusters for kind in ("cluster", "topic", "group")]
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _CLUSTER_ACTIONS, "Resource": resources}]}))
    return arn


def _cluster(ctx, msk, name: str, subnets: list[str], group_id: str) -> str:
    arn = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={"VpcConfigs": [{"SubnetIds": subnets, "SecurityGroupIds": [group_id]}],
                    "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}}},
        Tags={"sim2real": CHECK},
    )["ClusterArn"]

    def _remove(a=arn):
        read = lambda: msk.describe_cluster_v2(ClusterArn=a)["ClusterInfo"]["State"]  # noqa: E731
        now = _wait(lambda: _phase(read), lambda s: s in ("ACTIVE", "FAILED", "DELETING", "MISSING"),
                    _BUILD_S, f"cluster {a} deletable")
        if now in ("ACTIVE", "FAILED"):
            try:
                msk.delete_cluster(ClusterArn=a)
            except ClientError as exc:
                if _err(exc) != "NotFoundException":
                    raise
        _wait(lambda: _phase(read), lambda s: s == "MISSING", _TEARDOWN_S, f"cluster {a} removed")

    ctx.on_cleanup(_remove)
    return arn


def _replicator(ctx, msk, name, role_arn, source, target, network, topics) -> str:
    arn = msk.create_replicator(
        ReplicatorName=name,
        ServiceExecutionRoleArn=role_arn,
        KafkaClusters=[{"AmazonMskCluster": {"MskClusterArn": source}, "VpcConfig": network},
                       {"AmazonMskCluster": {"MskClusterArn": target}, "VpcConfig": network}],
        ReplicationInfoList=[{
            "SourceKafkaClusterArn": source, "TargetKafkaClusterArn": target,
            "TargetCompressionType": "NONE",
            "TopicReplication": {"TopicsToReplicate": [topics],
                                 "CopyTopicConfigurations": True,
                                 "CopyAccessControlListsForTopics": False,
                                 "DetectAndCopyNewTopics": False},
            "ConsumerGroupReplication": {"ConsumerGroupsToReplicate": [topics],
                                         "DetectAndCopyNewConsumerGroups": False,
                                         "SynchroniseConsumerGroupOffsets": False}}],
        Tags={"sim2real": CHECK},
    )["ReplicatorArn"]

    def _remove(a=arn):
        read = lambda: msk.describe_replicator(ReplicatorArn=a)["ReplicatorState"]  # noqa: E731
        now = _wait(lambda: _phase(read), lambda s: s != "CREATING", _START_S,
                    f"replicator {a} out of CREATING")
        if now not in ("DELETING", "MISSING"):
            try:
                msk.delete_replicator(ReplicatorArn=a)
            except ClientError as exc:
                if _err(exc) != "NotFoundException":
                    raise
        _wait(lambda: _phase(read), lambda s: s == "MISSING", _TEARDOWN_S, f"replicator {a} removed")

    ctx.on_cleanup(_remove)
    return arn


def _walk(msk, prefix: str, size: int) -> tuple[list[list[str]], int]:
    """The ARNs of each ListReplicators page for prefix at page size `size`, and the tokens issued."""
    pages, token, issued = [], None, 0
    for _ in range(_MAX_PAGES):
        kw = {"NextToken": token} if token else {}
        page = msk.list_replicators(ReplicatorNameFilter=prefix, MaxResults=size, **kw)
        pages.append([r["ReplicatorArn"] for r in page["Replicators"]])
        token = page.get("NextToken")
        if not token:
            return pages, issued
        issued += 1
    raise AssertionError(f"ListReplicators for {prefix!r} issued tokens past {_MAX_PAGES} pages")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListReplicators under a name prefix, one replicator per page, pages through both of the
    check's replicators exactly once, and the pages joined equal the single unpaged answer.

    Reference: https://docs.aws.amazon.com/MSK/2.0/APIReference/v1-replicators.html
    """
    msk, ec2, iam = ctx.client("kafka"), ctx.client("ec2"), ctx.client("iam")
    net = ctx.network()
    zones = net.availability_zones[:3]
    assert len(zones) >= 2, f"the network spans {len(zones)} zone(s); a serverless cluster needs 2"
    subnets = [net.subnets[z] for z in zones]
    group_id = _peer_group(ctx, ec2, net.vpc_id)

    left_name = ctx.unique_name("sim2real-rpage-l-")
    right_name = ctx.unique_name("sim2real-rpage-r-")
    # Created ahead of the clusters, whose builds give the role time to propagate.
    role_arn = _service_role(ctx, iam, [left_name, right_name])
    left = _cluster(ctx, msk, left_name, subnets, group_id)
    right = _cluster(ctx, msk, right_name, subnets, group_id)
    for arn in (left, right):
        read = lambda a=arn: msk.describe_cluster_v2(ClusterArn=a)["ClusterInfo"]["State"]  # noqa: E731
        state = _wait(read, lambda s: s in ("ACTIVE", "FAILED"), _room(ctx, _BUILD_S),
                      f"cluster {arn} settling")
        assert state == "ACTIVE", f"a serverless cluster settled {state!r}, expected ACTIVE"

    prefix = ctx.unique_name("sim2real-rpage-")
    network = {"SubnetIds": subnets, "SecurityGroupIds": [group_id]}
    own = []
    for suffix, topics in (("a", "sim2real-north-.*"), ("b", "sim2real-south-.*")):
        own.append(_replicator(ctx, msk, f"{prefix}-{suffix}", role_arn, left, right, network,
                               topics))
    for arn in own:
        read = lambda a=arn: msk.describe_replicator(ReplicatorArn=a)["ReplicatorState"]  # noqa: E731
        state = _wait(read, lambda s: s in ("RUNNING", "FAILED"), _room(ctx, _START_S),
                      f"replicator {arn} settling")
        assert state == "RUNNING", f"a replicator settled {state!r}, expected RUNNING"

    unpaged_pages, _ = _wait(lambda: _walk(msk, prefix, 100),
                             lambda got: sorted(a for p in got[0] for a in p) == sorted(own),
                             _room(ctx, 300.0), f"ListReplicators listing both replicators under {prefix}")
    unpaged = [a for p in unpaged_pages for a in p]
    assert len(unpaged_pages) == 1, (
        f"two replicators at MaxResults=100 came back in {len(unpaged_pages)} pages, expected 1"
    )

    pages, issued = _walk(msk, prefix, 1)
    oversized = [len(p) for p in pages if len(p) > 1]
    assert oversized == [], f"MaxResults=1 returned pages of {oversized!r} replicators"
    joined = [a for p in pages for a in p]
    assert len(joined) == len(set(joined)), f"paging repeated a replicator: {len(joined)} items, {len(set(joined))} distinct"
    assert sorted(joined) == sorted(unpaged), (
        f"pages of one joined to {len(joined)} item(s), the unpaged list has {len(unpaged)}; "
        f"own replicators found paged: {sum(a in joined for a in own)} of {len(own)}"
    )
    assert issued >= 1, f"two replicators at MaxResults=1 issued {issued} NextToken(s), expected at least 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
