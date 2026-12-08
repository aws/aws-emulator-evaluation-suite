"""deploy-cfn-msk-replicator-serverless-pair-round-trip-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-msk-replicator-serverless-pair-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "kafka"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds

def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


#: DescribeReplicator on an ARN MSK no longer holds (the apostrophe is U+2019).
_REPLICATOR_GONE = (
    "NotFoundException",
    "Invalid parameter replicatorArn: The requested resource doesn’t exist.",
)
#: TagResource on an ARN MSK no longer holds.
_TAG_GONE = ("NotFoundException", "Resource was not found")
_TOPICS = ["sim2real-orders-.*", "sim2real-audit-.*"]
_GROUPS = ["sim2real-readers-.*"]
_DESCRIPTION = "sim2real same-region serverless pair"
#: Actions the execution role grants on its own two clusters, their topics and their groups.
_KAFKA_ACTIONS = [
    "kafka-cluster:Connect", "kafka-cluster:DescribeCluster", "kafka-cluster:AlterCluster",
    "kafka-cluster:DescribeClusterDynamicConfiguration", "kafka-cluster:DescribeTopic",
    "kafka-cluster:CreateTopic", "kafka-cluster:AlterTopic", "kafka-cluster:ReadData",
    "kafka-cluster:WriteData", "kafka-cluster:WriteDataIdempotently",
    "kafka-cluster:DescribeTopicDynamicConfiguration",
    "kafka-cluster:AlterTopicDynamicConfiguration", "kafka-cluster:DescribeGroup",
    "kafka-cluster:AlterGroup",
]


def _scoped(cluster_name):
    base = "arn:${AWS::Partition}:kafka:${AWS::Region}:${AWS::AccountId}"
    return [{"Fn::Sub": f"{base}:{kind}/{cluster_name}/*"} for kind in ("cluster", "topic", "group")]


def _cluster(name, subnets):
    return {"Type": "AWS::MSK::ServerlessCluster", "Properties": {
        "ClusterName": name,
        "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}},
        "VpcConfigs": [{"SubnetIds": subnets, "SecurityGroups": [{"Ref": "BrokerSg"}]}],
    }}


def _template(source_name, target_name, replicator_name):
    subnets = [{"Ref": f"Subnet{i}"} for i in range(3)]
    resources = {"Vpc": {"Type": "AWS::EC2::VPC", "Properties": {
        "CidrBlock": "10.47.0.0/16", "EnableDnsSupport": True, "EnableDnsHostnames": True}}}
    for i in range(3):
        resources[f"Subnet{i}"] = {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": f"10.47.{16 * i}.0/20",
            "AvailabilityZone": {"Fn::Select": [i, {"Fn::GetAZs": ""}]}}}
    resources["BrokerSg"] = {"Type": "AWS::EC2::SecurityGroup", "Properties": {
        "GroupDescription": "sim2real replicator to broker traffic", "VpcId": {"Ref": "Vpc"}}}
    resources["BrokerSgSelf"] = {"Type": "AWS::EC2::SecurityGroupIngress", "Properties": {
        "GroupId": {"Ref": "BrokerSg"}, "SourceSecurityGroupId": {"Ref": "BrokerSg"},
        "IpProtocol": "tcp", "FromPort": 9098, "ToPort": 9098}}
    resources["Source"] = _cluster(source_name, subnets)
    resources["Target"] = _cluster(target_name, subnets)
    resources["ExecRole"] = {"Type": "AWS::IAM::Role", "Properties": {
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "kafka.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}}}]},
        "Policies": [{"PolicyName": "replicate-own-pair", "PolicyDocument": {
            "Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": _KAFKA_ACTIONS,
                "Resource": _scoped(source_name) + _scoped(target_name)}]}}]}}
    vpc = {"SubnetIds": subnets, "SecurityGroupIds": [{"Ref": "BrokerSg"}]}
    resources["Replicator"] = {"Type": "AWS::MSK::Replicator",
                               "DependsOn": ["BrokerSgSelf"], "Properties": {
        "ReplicatorName": replicator_name,
        "Description": _DESCRIPTION,
        "ServiceExecutionRoleArn": {"Fn::GetAtt": ["ExecRole", "Arn"]},
        "KafkaClusters": [
            {"AmazonMskCluster": {"MskClusterArn": {"Ref": "Source"}}, "VpcConfig": vpc},
            {"AmazonMskCluster": {"MskClusterArn": {"Ref": "Target"}}, "VpcConfig": vpc},
        ],
        "ReplicationInfoList": [{
            "SourceKafkaClusterArn": {"Ref": "Source"},
            "TargetKafkaClusterArn": {"Ref": "Target"},
            "TargetCompressionType": "GZIP",
            "TopicReplication": {"TopicsToReplicate": _TOPICS, "CopyTopicConfigurations": True,
                                 "CopyAccessControlListsForTopics": False,
                                 "DetectAndCopyNewTopics": True},
            "ConsumerGroupReplication": {"ConsumerGroupsToReplicate": _GROUPS,
                                         "SynchroniseConsumerGroupOffsets": False,
                                         "DetectAndCopyNewConsumerGroups": False},
        }],
        "Tags": [{"Key": "sim2real-replicator", "Value": replicator_name}],
    }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "ReplicatorRef": {"Value": {"Ref": "Replicator"}},
            "ReplicatorArn": {"Value": {"Fn::GetAtt": ["Replicator", "ReplicatorArn"]}},
            "CurrentVersion": {"Value": {"Fn::GetAtt": ["Replicator", "CurrentVersion"]}},
            "SourceArn": {"Value": {"Ref": "Source"}},
            "TargetArn": {"Value": {"Ref": "Target"}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["ExecRole", "Arn"]}},
            "SgId": {"Value": {"Ref": "BrokerSg"}},
            "Subnets": {"Value": {"Fn::Join": [",", subnets]}},
        },
    })


def _listed(kafka, name):
    return [r["ReplicatorArn"] for r in paginate(
        kafka, "list_replicators", "Replicators", ReplicatorNameFilter=name)
        if r["ReplicatorName"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation MSK Replicator over two serverless clusters reads back through MSK.

    Ref, ReplicatorArn and CurrentVersion match DescribeReplicator, which carries every templated
    property; once the stack is deleted MSK neither lists, describes nor tags the replicator.
    """
    cf = ctx.client("cloudformation")
    kafka = ctx.client("kafka")
    stack = ctx.unique_name("sim2real-cfnmskr-")
    source = ctx.unique_name("sim2real-mskr-src-")
    target = ctx.unique_name("sim2real-mskr-dst-")
    name = ctx.unique_name("sim2real-mskr-")

    stack_id = create_stack(ctx, cf, stack, _template(source, target, name),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=2400.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    # The model types CurrentVersion as a plain string: a non-empty token with no whitespace.
    assert re.fullmatch(r"\S+", out.get("CurrentVersion", "")), (
        f"GetAtt CurrentVersion is {out.get('CurrentVersion')!r}, expected a non-empty token"
    )
    partition = stack_id.split(":")[1]
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Replicator"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == out["ReplicatorRef"] == out["ReplicatorArn"], (
        f"physical id {physical!r}, Ref {out['ReplicatorRef']!r}, "
        f"GetAtt ReplicatorArn {out['ReplicatorArn']!r} differ"
    )
    prefix = f"arn:{partition}:kafka:{ctx.region}:{ctx.account}:replicator/{name}/"
    assert physical.startswith(prefix), f"replicator ARN does not start with {prefix!r}"

    # Ref against an independent, paginated list filtered by the templated name.
    listed = until(lambda: _listed(kafka, name), bool)
    assert listed == [physical], f"ListReplicators holds {len(listed)} match(es) for the Ref"

    # The replicator settles out of CREATING on its own; only its terminal state is graded.
    desc = until(lambda: kafka.describe_replicator(ReplicatorArn=physical),
                 lambda d: d["ReplicatorState"] != "CREATING", timeout_s=1800.0)
    got = {k: desc.get(k) for k in ("ReplicatorArn", "ReplicatorName", "ReplicatorDescription",
                                    "ServiceExecutionRoleArn", "ReplicatorState", "CurrentVersion")}
    want = {"ReplicatorArn": physical, "ReplicatorName": name,
            "ReplicatorDescription": _DESCRIPTION, "ServiceExecutionRoleArn": out["RoleArn"],
            "ReplicatorState": "RUNNING", "CurrentVersion": out["CurrentVersion"]}
    assert got == want, f"DescribeReplicator reads {got!r}, expected {want!r}"

    subnets = sorted(out["Subnets"].split(","))
    clusters = {c["AmazonMskCluster"]["MskClusterArn"]: c for c in desc["KafkaClusters"]}
    seen = sorted((arn, sorted(c["VpcConfig"]["SubnetIds"]), c["VpcConfig"]["SecurityGroupIds"])
                  for arn, c in clusters.items())
    expected = sorted((arn, subnets, [out["SgId"]]) for arn in (out["SourceArn"], out["TargetArn"]))
    assert seen == expected, f"KafkaClusters {seen!r}, expected {expected!r}"

    infos = desc["ReplicationInfoList"]
    assert len(infos) == 1, f"ReplicationInfoList holds {len(infos)} entries"
    info = infos[0]
    aliases = (info["SourceKafkaClusterAlias"], info["TargetKafkaClusterAlias"])
    want_aliases = (clusters[out["SourceArn"]]["KafkaClusterAlias"],
                    clusters[out["TargetArn"]]["KafkaClusterAlias"])
    assert aliases == want_aliases, f"replication aliases {aliases!r}, clusters {want_aliases!r}"
    assert info["TargetCompressionType"] == "GZIP", f"compression {info['TargetCompressionType']!r}"
    topic = info["TopicReplication"]
    topic_got = {k: topic.get(k) for k in ("CopyTopicConfigurations",
                                           "CopyAccessControlListsForTopics",
                                           "DetectAndCopyNewTopics")}
    assert (sorted(topic["TopicsToReplicate"]), topic_got) == (sorted(_TOPICS), {
        "CopyTopicConfigurations": True, "CopyAccessControlListsForTopics": False,
        "DetectAndCopyNewTopics": True}), f"TopicReplication reads {topic!r}"
    group = info["ConsumerGroupReplication"]
    group_got = {k: group.get(k) for k in ("SynchroniseConsumerGroupOffsets",
                                           "DetectAndCopyNewConsumerGroups")}
    assert (sorted(group["ConsumerGroupsToReplicate"]), group_got) == (sorted(_GROUPS), {
        "SynchroniseConsumerGroupOffsets": False, "DetectAndCopyNewConsumerGroups": False}), (
        f"ConsumerGroupReplication reads {group!r}"
    )

    tag_map = kafka.list_tags_for_resource(ResourceArn=physical)["Tags"]
    own = {k: v for k, v in tag_map.items() if not k.startswith("aws:")}
    assert own == {"sim2real": stack, "sim2real-replicator": name}, f"replicator tags {own!r}"

    # TagResource works on the live replicator, so its refusal after the delete is the delete's.
    kafka.tag_resource(ResourceArn=physical, Tags={"sim2real-probe": "live"})
    tagged = kafka.list_tags_for_resource(ResourceArn=physical)["Tags"]
    assert tagged.get("sim2real-probe") == "live", f"TagResource not read back: {tagged!r}"

    # Deleting the stack removes the replicator from MSK's list, its describe and its tagging.
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, timeout_s=1800.0)
    assert status == "DELETE_COMPLETE", (
        f"stack delete ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    until_raises(lambda: kafka.describe_replicator(ReplicatorArn=physical), timeout_s=300.0)
    expect_error(lambda: kafka.describe_replicator(ReplicatorArn=physical), *_REPLICATOR_GONE)
    expect_error(lambda: kafka.tag_resource(ResourceArn=physical, Tags={"sim2real-probe": "dead"}),
                 *_TAG_GONE)
    remaining = until(lambda: _listed(kafka, name), lambda r: r == [], timeout_s=300.0)
    assert remaining == [], f"ListReplicators still holds {len(remaining)} match(es)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
