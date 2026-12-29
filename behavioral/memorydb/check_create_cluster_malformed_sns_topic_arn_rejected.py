"""create-cluster-malformed-sns-topic-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-malformed-sns-topic-arn-rejected"
GROUP = "clusters"
SERVICES = ["memorydb"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_NODE = "db.t4g.small"
_BAD_TOPIC = "The provided customer sns topic arn is invalid"
_NO_TOPIC = ("NotFound", "Topic does not exist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """The (code, message) ``call`` is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _assert_topic_arn(ctx, arn: str, name: str) -> None:
    """The ARN CreateTopic returned names an SNS topic of this Region and account by its own name."""
    pattern = rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}"
    assert re.fullmatch(pattern, arn), f"CreateTopic for {name} returned an ARN of shape {arn!r}"


def _await_topic_gone(ctx, sns, arn: str) -> None:
    """Poll GetTopicAttributes until the deleted topic reads NotFound, within the check's budget."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        try:
            sns.get_topic_attributes(TopicArn=arn)
            got = None
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        if got is not None:
            assert got == _NO_TOPIC, f"the deleted topic reads back as {got!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted topic still read as present after {cap:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses an SnsTopicArn that is not an SNS topic ARN with
    InvalidParameterValueException and leaves no cluster, while the ARN of the caller's own topic,
    and of one since deleted, pass that check and stop at the missing ACL."""
    ec2 = ctx.client("ec2")
    m = ctx.client("memorydb")
    sns = ctx.client("sns")

    vpc = ec2.create_vpc(
        CidrBlock="10.65.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": _LABEL}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.65.1.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    group = ctx.unique_name("sim2real-csns-sg-").lower()
    m.create_subnet_group(SubnetGroupName=group, SubnetIds=[subnet], Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: m.delete_subnet_group(SubnetGroupName=group),
                             "SubnetGroupNotFoundFault"))

    topic_name = ctx.unique_name("sim2real-csns-t-")
    topic = sns.create_topic(Name=topic_name, Tags=_LABEL)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic))
    _assert_topic_arn(ctx, topic, topic_name)
    gone_name = ctx.unique_name("sim2real-csns-gone-")
    gone = sns.create_topic(Name=gone_name, Tags=_LABEL)["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=gone))
    _assert_topic_arn(ctx, gone, gone_name)
    assert gone != topic, "two topics with different names were given the same ARN"
    sns.get_topic_attributes(TopicArn=topic)
    sns.delete_topic(TopicArn=gone)
    _await_topic_gone(ctx, sns, gone)
    queue_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{ctx.unique_name('sim2real-csns-q-')}"

    # The ACL is never created, so no request here can produce a cluster.
    acl = ctx.unique_name("sim2real-csns-noacl-").lower()

    def create(topic_arn: str):
        cluster = ctx.unique_name("sim2real-csns-c-").lower()
        ctx.on_cleanup(_teardown(lambda n=cluster: m.delete_cluster(ClusterName=n),
                                 "ClusterNotFoundFault"))
        got = _refusal(lambda: m.create_cluster(
            ClusterName=cluster, NodeType=_NODE, ACLName=acl, SubnetGroupName=group,
            SnsTopicArn=topic_arn, NumShards=1, NumReplicasPerShard=0, Tags=_LABEL))
        return cluster, got

    no_acl = ("ACLNotFoundFault", f"ACL {acl} not found")
    _, got = create(topic)
    assert got == no_acl, f"the caller's own topic ARN was answered {got!r}, expected {no_acl!r}"
    _, got = create(gone)
    assert got == no_acl, f"a deleted topic's ARN was answered {got!r}, expected {no_acl!r}"

    for label, arn in (("a value that is no ARN", "sim2real-not-an-arn"),
                       ("an SQS queue ARN", queue_arn)):
        cluster, got = create(arn)
        assert got == ("InvalidParameterValueException", _BAD_TOPIC), (
            f"SnsTopicArn set to {label} was answered {got!r}"
        )
        absent = _refusal(lambda c=cluster: m.describe_clusters(ClusterName=c))
        assert absent == ("ClusterNotFoundFault", f"Cluster {cluster} not found."), (
            f"after refusing {label} the cluster reads back as {absent!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
