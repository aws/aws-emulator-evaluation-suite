"""deploy-dax-cluster-unknown-node-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-dax-cluster-unknown-node-type-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "dax"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice."""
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
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by name; a stack never accepted is nothing to delete."""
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
    """CreateStack tagged sim2real=<name>, its delete registered before the call."""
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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


def expect_error(fn, code, message, *names, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, each run-made name read as ``<name>``."""
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for name in sorted(names, key=len, reverse=True):
            text = text.replace(name, "<name>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_NODE_TYPE = "dax.t3.small"
_WINDOW = "sun:05:00-sun:06:00"
# A DAX cluster takes several minutes to reach available; the stack waits on it.
_CREATE_WAIT_S = 1500.0


def _cache_template(cluster, subnet_group, param_group, description):
    """VPC, subnet group, parameter group, role and one-node TLS cluster with SSE."""
    partition_acct = "arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}"
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": "10.83.0.0/16",
            "Tags": [{"Key": "Name", "Value": cluster}],
        }},
        "SubnetA": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.1.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "SubnetB": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.2.0/24",
            "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]},
        }},
        "CacheSg": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real dax nodes, no ingress",
            "VpcId": {"Ref": "Net"},
        }},
        "Subnets": {"Type": "AWS::DAX::SubnetGroup", "Properties": {
            "SubnetGroupName": subnet_group,
            "SubnetIds": [{"Ref": "SubnetA"}, {"Ref": "SubnetB"}],
        }},
        "Params": {"Type": "AWS::DAX::ParameterGroup", "Properties": {
            "ParameterGroupName": param_group,
            "Description": "sim2real dax parameters",
        }},
        "CacheRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "dax.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]},
            "Policies": [{"PolicyName": "read-one-table", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": ["dynamodb:GetItem"],
                    "Resource": {"Fn::Sub": partition_acct + ":table/" + cluster},
                }]}}],
        }},
        "Cache": {"Type": "AWS::DAX::Cluster", "Properties": {
            "ClusterName": cluster,
            "Description": description,
            "NodeType": _NODE_TYPE,
            "ReplicationFactor": 1,
            "IAMRoleARN": {"Fn::GetAtt": ["CacheRole", "Arn"]},
            "SubnetGroupName": {"Ref": "Subnets"},
            "ParameterGroupName": {"Ref": "Params"},
            "SecurityGroupIds": [{"Fn::GetAtt": ["CacheSg", "GroupId"]}],
            "SSESpecification": {"SSEEnabled": True},
            "ClusterEndpointEncryptionType": "TLS",
            "NetworkType": "ipv4",
            "PreferredMaintenanceWindow": _WINDOW,
            "Tags": {"sim2real-dax-cluster": cluster},
        }},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "CacheRef": {"Value": {"Ref": "Cache"}},
            "CacheArn": {"Value": {"Fn::GetAtt": ["Cache", "Arn"]}},
            "Discovery": {"Value": {"Fn::GetAtt": ["Cache", "ClusterDiscoveryEndpoint"]}},
            "DiscoveryUrl": {"Value": {"Fn::GetAtt": ["Cache", "ClusterDiscoveryEndpointURL"]}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["CacheRole", "Arn"]}},
            "SgId": {"Value": {"Fn::GetAtt": ["CacheSg", "GroupId"]}},
        },
    })


def _listed_clusters(dax, name):
    """Every cluster of that name across all DescribeClusters pages."""
    return [c for c in paginate(dax, "describe_clusters", "Clusters") if c["ClusterName"] == name]


_BAD_NODE_TYPE = "dax.z9.small"
# Masked text of the handler's refusal, as AWS returned it.
_REJECTED = (
    f"Node type {_BAD_NODE_TYPE} is not supported "
    "(Service: Dax, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _deploy(ctx, cf, label, node_type):
    """Create one stack whose only varied property is the cluster's NodeType."""
    cluster = ctx.unique_name("sim2real")
    names = (cluster, ctx.unique_name(f"sim2real-cfndax-{label}-sng-"),
             ctx.unique_name(f"sim2real-cfndax-{label}-pg-"))
    body = _cache_template(*names, f"sim2real cache {cluster}").replace(
        json.dumps(_NODE_TYPE), json.dumps(node_type))
    stack_id = create_stack(ctx, cf, ctx.unique_name(f"sim2real-cfndax-{label}-"), body,
                            Capabilities=["CAPABILITY_IAM"])
    return stack_id, cluster


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation DAX cluster with an unknown NodeType is refused by DAX and rolls back.

    No cluster of that name exists, while the same template with a real node type deploys.
    """
    cf = ctx.client("cloudformation")
    dax = ctx.client("dax")

    bad_id, bad_cluster = _deploy(ctx, cf, "bad", _BAD_NODE_TYPE)
    status = wait_stack(cf, bad_id, timeout_s=_CREATE_WAIT_S)
    assert status == "ROLLBACK_COMPLETE", (
        f"stack with an unknown node type ended {status!r}: "
        f"{decisive_rows(stack_events(cf, bad_id))!r}"
    )
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by DAX: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Cache")
    got = handler_reason(reason, ctx.account, bad_cluster)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    listed = _listed_clusters(dax, bad_cluster)
    assert listed == [], f"the refused cluster is listed {len(listed)} time(s)"
    not_found = ("ClusterNotFoundFault", "Cluster <name> not found.")
    expect_error(lambda: dax.describe_clusters(ClusterNames=[bad_cluster]), *not_found,
                 bad_cluster)

    # Positive control: the same template with the node type DAX offers.
    good_id, good_cluster = _deploy(ctx, cf, "good", _NODE_TYPE)
    status = wait_stack(cf, good_id, timeout_s=_CREATE_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good = until(lambda: _listed_clusters(dax, good_cluster), bool)
    read = [(c["Status"], c["NodeType"], c["TotalNodes"]) for c in good]
    assert read == [("available", _NODE_TYPE, 1)], f"control cluster reads {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
