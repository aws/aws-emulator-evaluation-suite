"""deploy-ecs-gateway-cluster-association-duplicate-pair-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-ecs-gateway-cluster-association-duplicate-pair-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ecs"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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
    """CreateStack tagged with the run name (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name, so the tag value is unique per run. The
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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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



# ---- Check-specific: the templates, then run(). ----


def _owner_template(role, cluster, gateway):
    """A cluster, an internal gateway on two private subnets, and the association joining them."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    reads = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["ec2:DescribeSubnets", "ec2:DescribeVpcs"],
        "Resource": "*"}]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "GatewayRole": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role, "AssumeRolePolicyDocument": trust,
                "Policies": [{"PolicyName": "describe-network", "PolicyDocument": reads}]}},
            "Network": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.63.0.0/16"}},
            "ZoneOne": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": "10.63.0.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
            "ZoneTwo": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": "10.63.1.0/24",
                "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]}}},
            "Pool": {"Type": "AWS::ECS::Cluster", "Properties": {"ClusterName": cluster}},
            "Front": {"Type": "AWS::ECS::Gateway", "Properties": {
                "GatewayName": gateway,
                "InfrastructureRoleArn": {"Fn::GetAtt": ["GatewayRole", "Arn"]},
                "DeletionProtection": False,
                "Configuration": {"HostSharedAlb": {
                    "Scheme": "internal",
                    "NetworkConfiguration": {
                        "Subnets": [{"Ref": "ZoneOne"}, {"Ref": "ZoneTwo"}],
                        "IpAddressType": "ipv4"}}}}},
            "Pair": {"Type": "AWS::ECS::GatewayClusterAssociations", "Properties": {
                "Gateway": {"Ref": "Front"}, "Cluster": {"Ref": "Pool"}}},
        },
        "Outputs": {"FrontArn": {"Value": {"Ref": "Front"}},
                    "PairRef": {"Value": {"Ref": "Pair"}}},
    })


def _second_pair_template(gateway_arn, cluster):
    """A lone association declaring a gateway-cluster pair by its gateway ARN and cluster name."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Again": {"Type": "AWS::ECS::GatewayClusterAssociations", "Properties": {
            "Gateway": gateway_arn, "Cluster": cluster}}},
    })


def placeholders(text, values):
    """``text`` with each run value in ``values`` (longest first) replaced by its placeholder."""
    for value in sorted(values, key=len, reverse=True):
        text = text.replace(value, values[value])
    return text


def _pairs(ecs, gateway_arn):
    return paginate(ecs, "list_gateway_cluster_associations", "gatewayClusterAssociations",
                    gateway=gateway_arn)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CloudFormation stack declaring an existing ECS gateway-cluster association fails.

    The handler reports the pair as existing, and its rollback leaves the first stack's
    association ACTIVE and the only one the gateway lists.
    """
    cf = ctx.client("cloudformation")
    ecs = ctx.client("ecs")
    role = ctx.unique_name("sim2real-cfngwd-role-")
    cluster = ctx.unique_name("sim2real-cfngwd-cl-")
    gateway = ctx.unique_name("sim2real-cfngwd-gw-")

    # Positive control: the first stack's association deploys and lists ACTIVE.
    owner_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfngwd-owner-"),
                            _owner_template(role, cluster, gateway),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, owner_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"owning stack ended {status!r}: {decisive_rows(stack_events(cf, owner_id))!r}"
    )
    out = stack_outputs(cf, owner_id)
    gateway_arn = out["FrontArn"]
    partition = owner_id.split(":")[1]
    want = [{"gatewayArn": gateway_arn,
             "clusterArn": f"arn:{partition}:ecs:{ctx.region}:{ctx.account}:cluster/{cluster}",
             "status": "ACTIVE"}]
    listed = until(lambda: _pairs(ecs, gateway_arn), bool)
    assert listed == want, f"the first association lists {listed!r}, expected {want!r}"
    assert out["PairRef"] == f"{gateway_arn}|{cluster}", f"association Ref {out['PairRef']!r}"

    dup_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfngwd-dup-"),
                          _second_pair_template(gateway_arn, cluster))
    status = wait_stack(cf, dup_id)
    assert status == "ROLLBACK_COMPLETE", f"duplicate stack ended {status!r}"
    rows = validation_rows(cf, dup_id)
    assert rows == [], f"refused by early validation: {rows!r}"
    # CloudFormation names the pair's composite identifier and the stack that already owns it.
    reason = failed_reason(stack_events(cf, dup_id), "Again")
    shown = placeholders(reason, {gateway_arn: "<gateway-arn>", cluster: "<cluster>",
                                  owner_id: "<owner-stack-id>"})
    expected = "<gateway-arn>|<cluster> already exists in stack <owner-stack-id>"
    assert shown == expected, f"duplicate refused with {shown!r}, expected {expected!r}"

    # The rollback leaves the owning stack's association in place and alone.
    kept = _pairs(ecs, gateway_arn)
    assert kept == want, f"associations after the rollback {kept!r}, expected {want!r}"
    owner = cf.describe_stacks(StackName=owner_id)["Stacks"][0]["StackStatus"]
    assert owner == "CREATE_COMPLETE", f"owning stack after the rollback is {owner!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
