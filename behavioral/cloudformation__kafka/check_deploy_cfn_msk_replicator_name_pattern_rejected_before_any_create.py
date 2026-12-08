"""deploy-cfn-msk-replicator-name-pattern-rejected-before-any-create."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-msk-replicator-name-pattern-rejected-before-any-create"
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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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
    # MSK refuses an underscore in ReplicatorNameFilter, so filter by the shared prefix only.
    return [r["ReplicatorArn"] for r in paginate(
        kafka, "list_replicators", "Replicators", ReplicatorNameFilter="sim2real")
        if r["ReplicatorName"] == name]


def _own_clusters(kafka, *names):
    return sorted(c["ClusterName"] for name in names for c in paginate(
        kafka, "list_clusters_v2", "ClusterInfoList", ClusterNameFilter=name)
        if c["ClusterName"] == name)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation MSK Replicator whose ReplicatorName holds an underscore fails validation.

    Neither cluster nor the replicator is created, while the same template with a hyphenated name
    deploys a RUNNING replicator of that name, which its stack's delete removes.
    """
    cf = ctx.client("cloudformation")
    kafka = ctx.client("kafka")
    pattern = "^[0-9A-Za-z][0-9A-Za-z-]{0,}$"
    bad = {"source": ctx.unique_name("sim2real-mskrn-src-"),
           "target": ctx.unique_name("sim2real-mskrn-dst-"),
           "name": ctx.unique_name("sim2real_mskrn_")}
    good = {"source": ctx.unique_name("sim2real-mskrn-src-"),
            "target": ctx.unique_name("sim2real-mskrn-dst-"),
            "name": ctx.unique_name("sim2real-mskrn-")}

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnmskrn-bad-"),
                          _template(bad["source"], bad["target"], bad["name"]),
                          Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"refused stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    want_rows = [("Replicator", "PROPERTY_VALIDATION", "FAILED", "FAIL",
                  f"Property value [{bad['name']}] does not match pattern: {pattern}",
                  "/Resources/Replicator/Properties/ReplicatorName")]
    assert rows == want_rows, f"validation rows {rows!r}, expected {want_rows!r}"
    left = (_own_clusters(kafka, bad["source"], bad["target"]), _listed(kafka, bad["name"]))
    assert left == ([], []), f"the refused stack left clusters / replicators: {left!r}"

    # Control: the identical template, only ReplicatorName hyphenated.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnmskrn-ok-"),
                           _template(good["source"], good["target"], good["name"]),
                           Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, good_id, timeout_s=2400.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    listed = until(lambda: _listed(kafka, good["name"]), bool)
    assert len(listed) == 1, f"ListReplicators holds {len(listed)} match(es) for the control"
    desc = until(lambda: kafka.describe_replicator(ReplicatorArn=listed[0]),
                 lambda d: d["ReplicatorState"] != "CREATING", timeout_s=1800.0)
    got = (desc["ReplicatorName"], desc["ReplicatorState"])
    assert got == (good["name"], "RUNNING"), f"control replicator reads {got!r}"
    assert _own_clusters(kafka, good["source"], good["target"]) == sorted(
        [good["source"], good["target"]]), "the control stack's clusters are not both listed"

    # The control stack is deleted in the body, and MSK then lists neither its replicator nor
    # its clusters.
    cf.delete_stack(StackName=good_id)
    status = wait_stack(cf, good_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, timeout_s=1800.0)
    assert status == "DELETE_COMPLETE", (
        f"control delete ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    gone = until(lambda: (_own_clusters(kafka, good["source"], good["target"]),
                          _listed(kafka, good["name"])),
                 lambda r: r == ([], []), timeout_s=600.0)
    assert gone == ([], []), f"the deleted control stack left clusters / replicators: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
