"""list-replicators-page-size-above-limit-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-replicators-page-size-above-limit-rejected"
GROUP = "pagination"
SERVICES = ["kafka"]

_PAGE_CAP = 100
_SASL_IAM_PORT = 9098
_CLUSTER_UP_S = 1200.0
_REPLICATOR_UP_S = 1500.0
_GONE_S = 1500.0
_REPLICATION_ACTIONS = [
    "kafka-cluster:Connect", "kafka-cluster:DescribeCluster", "kafka-cluster:AlterCluster",
    "kafka-cluster:DescribeClusterDynamicConfiguration", "kafka-cluster:DescribeTopic",
    "kafka-cluster:CreateTopic", "kafka-cluster:AlterTopic", "kafka-cluster:ReadData",
    "kafka-cluster:WriteData", "kafka-cluster:WriteDataIdempotently",
    "kafka-cluster:DescribeTopicDynamicConfiguration",
    "kafka-cluster:AlterTopicDynamicConfiguration", "kafka-cluster:DescribeGroup",
    "kafka-cluster:AlterGroup",
]


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _bounded(ctx, want_s: float) -> float:
    """want_s, cut to what the runner still allows minus a short margin."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 15.0))


def _poll_until(read, done, budget_s: float, what: str):
    """Call read() until done(value) holds, backing off from 2 s to 20 s; fail after budget_s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: last read {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.4, 20.0)


def _or_absent(read):
    """read()'s value, or "ABSENT" when the resource answers NotFoundException."""
    try:
        return read()
    except ClientError as exc:
        if _code(exc) == "NotFoundException":
            return "ABSENT"
        raise


def _refusal(call) -> tuple[str, str, int]:
    """The (code, message, HTTP status) of the ClientError call() raises; an accepted call fails."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _make_group(ctx, ec2, vpc_id: str) -> str:
    """A security group whose members reach each other on the SASL/IAM broker port."""
    gid = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rcap-sg-"),
        Description="sim2real replicator page-size check",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]

    def _drop(group=gid):
        _poll_until(lambda: ec2.describe_network_interfaces(
                        Filters=[{"Name": "group-id", "Values": [group]}])["NetworkInterfaces"],
                    lambda enis: not enis, _GONE_S, f"interfaces still in group {group}")
        try:
            ec2.delete_security_group(GroupId=group)
        except ClientError as exc:
            if _code(exc) != "InvalidGroup.NotFound":
                raise

    ctx.on_cleanup(_drop)
    ec2.authorize_security_group_ingress(
        GroupId=gid,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _SASL_IAM_PORT, "ToPort": _SASL_IAM_PORT,
                        "UserIdGroupPairs": [{"GroupId": gid}]}],
    )
    return gid


def _make_role(ctx, iam, cluster_names: list[str]) -> str:
    """An execution role MSK may assume for this account, limited to the named clusters."""
    name = ctx.unique_name("sim2real-rcap-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "kafka.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _drop(role=name):
        for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName="mirror"),
                     lambda: iam.delete_role(RoleName=role)):
            try:
                undo()
            except ClientError as exc:
                if _code(exc) != "NoSuchEntity":
                    raise

    ctx.on_cleanup(_drop)
    partition = arn.split(":")[1]
    scope = [f"arn:{partition}:kafka:{ctx.region}:{ctx.account}:{kind}/{cluster}/*"
             for cluster in cluster_names for kind in ("cluster", "topic", "group")]
    iam.put_role_policy(RoleName=name, PolicyName="mirror", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _REPLICATION_ACTIONS, "Resource": scope}]}))
    return arn


def _make_cluster(ctx, msk, name: str, vpc: dict) -> str:
    """A serverless cluster with IAM client auth; cleanup waits for it to settle, then deletes it."""
    arn = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={"VpcConfigs": [vpc], "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}}},
        Tags={"sim2real": CHECK},
    )["ClusterArn"]

    def _drop(cluster=arn):
        state = lambda: msk.describe_cluster_v2(ClusterArn=cluster)["ClusterInfo"]["State"]  # noqa: E731
        seen = _poll_until(lambda: _or_absent(state),
                           lambda s: s in ("ACTIVE", "FAILED", "DELETING", "ABSENT"),
                           _CLUSTER_UP_S, f"cluster {cluster} not yet deletable")
        if seen in ("ACTIVE", "FAILED"):
            try:
                msk.delete_cluster(ClusterArn=cluster)
            except ClientError as exc:
                if _code(exc) != "NotFoundException":
                    raise
        _poll_until(lambda: _or_absent(state), lambda s: s == "ABSENT", _GONE_S,
                    f"cluster {cluster} still present")

    ctx.on_cleanup(_drop)
    return arn


def _make_replicator(ctx, msk, name: str, role_arn: str, source: str, target: str,
                     vpc: dict) -> str:
    """One replicator from source to target; cleanup waits out CREATING, deletes, waits it gone."""
    arn = msk.create_replicator(
        ReplicatorName=name,
        ServiceExecutionRoleArn=role_arn,
        KafkaClusters=[{"AmazonMskCluster": {"MskClusterArn": source}, "VpcConfig": vpc},
                       {"AmazonMskCluster": {"MskClusterArn": target}, "VpcConfig": vpc}],
        ReplicationInfoList=[{
            "SourceKafkaClusterArn": source, "TargetKafkaClusterArn": target,
            "TargetCompressionType": "NONE",
            "TopicReplication": {"TopicsToReplicate": ["sim2real-cap-.*"],
                                 "CopyTopicConfigurations": False,
                                 "CopyAccessControlListsForTopics": False,
                                 "DetectAndCopyNewTopics": False},
            "ConsumerGroupReplication": {"ConsumerGroupsToReplicate": ["sim2real-cap-.*"],
                                         "DetectAndCopyNewConsumerGroups": False,
                                         "SynchroniseConsumerGroupOffsets": False}}],
        Tags={"sim2real": CHECK},
    )["ReplicatorArn"]

    def _drop(replicator=arn):
        state = lambda: msk.describe_replicator(ReplicatorArn=replicator)["ReplicatorState"]  # noqa: E731
        seen = _poll_until(lambda: _or_absent(state), lambda s: s != "CREATING", _REPLICATOR_UP_S,
                           f"replicator {replicator} still CREATING")
        if seen not in ("DELETING", "ABSENT"):
            try:
                msk.delete_replicator(ReplicatorArn=replicator)
            except ClientError as exc:
                if _code(exc) != "NotFoundException":
                    raise
        _poll_until(lambda: _or_absent(state), lambda s: s == "ABSENT", _GONE_S,
                    f"replicator {replicator} still present")

    ctx.on_cleanup(_drop)
    return arn


def _listed(msk, prefix: str, size: int) -> tuple[list[str], bool]:
    """The ARNs one ListReplicators page names under prefix at MaxResults=size, and whether it
    carried a NextToken."""
    page = msk.list_replicators(ReplicatorNameFilter=prefix, MaxResults=size)
    return [r["ReplicatorArn"] for r in page["Replicators"]], bool(page.get("NextToken"))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With one replicator under a name prefix, ListReplicators lists it on one page at
    MaxResults=100, refuses MaxResults=101 with a 400 BadRequestException, and still lists it
    at MaxResults=1, so the 100 ceiling is enforced on a live listing.

    Reference: https://docs.aws.amazon.com/MSK/2.0/APIReference/v1-replicators.html
    """
    msk, ec2, iam = ctx.client("kafka"), ctx.client("ec2"), ctx.client("iam")
    net = ctx.network()
    zones = net.availability_zones[:3]
    assert len(zones) >= 2, f"the network spans {len(zones)} zone(s); a serverless cluster needs 2"
    vpc = {"SubnetIds": [net.subnets[z] for z in zones],
           "SecurityGroupIds": [_make_group(ctx, ec2, net.vpc_id)]}

    source_name = ctx.unique_name("sim2real-rcap-src-")
    target_name = ctx.unique_name("sim2real-rcap-dst-")
    # The role exists before the clusters, whose builds outlast its propagation.
    role_arn = _make_role(ctx, iam, [source_name, target_name])
    source = _make_cluster(ctx, msk, source_name, vpc)
    target = _make_cluster(ctx, msk, target_name, vpc)
    for cluster in (source, target):
        settled = _poll_until(
            lambda c=cluster: msk.describe_cluster_v2(ClusterArn=c)["ClusterInfo"]["State"],
            lambda s: s in ("ACTIVE", "FAILED"), _bounded(ctx, _CLUSTER_UP_S),
            f"cluster {cluster} building")
        assert settled == "ACTIVE", f"a serverless cluster settled {settled!r}, expected ACTIVE"

    prefix = ctx.unique_name("sim2real-rcap-")
    mine = _make_replicator(ctx, msk, f"{prefix}-only", role_arn, source, target, vpc)
    settled = _poll_until(
        lambda: msk.describe_replicator(ReplicatorArn=mine)["ReplicatorState"],
        lambda s: s in ("RUNNING", "FAILED"), _bounded(ctx, _REPLICATOR_UP_S),
        "replicator starting")
    assert settled == "RUNNING", f"the replicator settled {settled!r}, expected RUNNING"

    _, more = _poll_until(lambda: _listed(msk, prefix, _PAGE_CAP),
                          lambda got: got[0] == [mine], _bounded(ctx, 300.0),
                          f"ListReplicators naming the replicator at MaxResults={_PAGE_CAP}")
    assert not more, f"one replicator at MaxResults={_PAGE_CAP} came back with a NextToken"

    over = _PAGE_CAP + 1
    code, message, status = _refusal(
        lambda: msk.list_replicators(ReplicatorNameFilter=prefix, MaxResults=over)
    )
    assert (code, message) == ("BadRequestException", "One or more of the parameters are not valid."), (
        f"MaxResults={over} answered {code!r} {message!r}"
    )
    assert status == 400, f"MaxResults={over} answered HTTP {status}, expected 400"

    # The legal neighbour after the refusal still names the replicator.
    smallest, _ = _listed(msk, prefix, 1)
    assert smallest == [mine], (
        f"MaxResults=1 after the refusal listed {len(smallest)} item(s), "
        f"the replicator among them: {mine in smallest}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
