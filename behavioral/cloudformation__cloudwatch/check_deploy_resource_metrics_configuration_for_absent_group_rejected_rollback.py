"""deploy-resource-metrics-configuration-for-absent-group-rejected-rollback."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resource-metrics-configuration-for-absent-group-rejected-rollback"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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
    """CreateStack carrying one stack tag valued with the run-unique ``name``; cleanup first.

    The tag propagates to every taggable resource. Registering the cleanup before the call means a
    stack AWS accepted is deleted even when the call itself raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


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


def _expect_absent(cw, arn, account, *names):
    """The configuration read of ``arn`` refuses with ResourceNotFoundException naming the ARN.

    The message is compared exactly with the account and run names masked.
    """
    try:
        cfg = cw.get_resource_metrics_configuration(ResourceArn=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), masked(err.get("Message") or "", account, *names))
        want = ("ResourceNotFoundException",
                f"Resource with ARN '{masked(arn, account, *names)}' not found")
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected ResourceNotFoundException, the read returned {cfg!r}")


# ---- Check-specific: the template, then run(). ----

_CACHE_WAIT_S = 1500.0  # a Valkey node takes minutes to provision
_SELECTION = [{"IncludeMetrics": ["valkey.command.calls"]}]
_REJECTED = (
    'Resource does not exist Response body: '
    '{"__type":"com.amazonaws.cloudwatch.v2010_08_01#ResourceNotFoundException"} '
    "(Service: CloudWatch; Operation: CreateResourceMetricsConfiguration; Status Code: 400; "
    "Error Code: ResourceNotFoundException; Request ID: <id>)",
    "NotFound",
)


def _group_arn_sub(group_ref):
    return {"Fn::Sub": "arn:${AWS::Partition}:elasticache:${AWS::Region}:${AWS::AccountId}:"
                       "replicationgroup:" + group_ref}


def _cache_template(group_id):
    """A no-ingress VPC with one Valkey node and a configuration on that live group (the control)."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.84.0.0/24"}},
        "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.84.0.64/26",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "NoIngress": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "closed group for a valkey node", "VpcId": {"Ref": "Vpc"},
        }},
        "Placement": {"Type": "AWS::ElastiCache::SubnetGroup", "Properties": {
            "Description": "placement for a valkey node", "SubnetIds": [{"Ref": "Subnet"}],
        }},
        "Group": {"Type": "AWS::ElastiCache::ReplicationGroup", "Properties": {
            "ReplicationGroupId": group_id,
            "ReplicationGroupDescription": "live group for the control configuration",
            "Engine": "valkey", "CacheNodeType": "cache.t4g.micro", "NumCacheClusters": 1,
            "AutomaticFailoverEnabled": False, "TransitEncryptionEnabled": True,
            "AtRestEncryptionEnabled": True, "CacheSubnetGroupName": {"Ref": "Placement"},
            "SecurityGroupIds": [{"Fn::GetAtt": ["NoIngress", "GroupId"]}],
        }},
        "Monitoring": {"Type": "AWS::CloudWatch::ResourceMetricsConfiguration", "Properties": {
            "ResourceArn": _group_arn_sub("${Group}"), "MetricSelections": _SELECTION,
        }},
    }})


def _lone_template(group_id):
    """The same configuration alone, naming a group id that was never created."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Monitoring": {"Type": "AWS::CloudWatch::ResourceMetricsConfiguration", "Properties": {
            "ResourceArn": _group_arn_sub(group_id), "MetricSelections": _SELECTION,
        }},
    }})


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack's ResourceMetricsConfiguration naming an absent replication group rolls back.

    The handler refuses the ARN and CloudWatch holds no configuration for it, while the same
    configuration on a live Valkey group deploys and reads back.
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    live = ctx.unique_name("rmc-live-").lower()[:40]
    absent = ctx.unique_name("rmc-absent-").lower()[:40]

    live_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-rmcneg-live-"),
                           _cache_template(live))
    status = wait_stack(cf, live_id, timeout_s=_CACHE_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, live_id))!r}"
    )
    partition = live_id.split(":")[1]
    live_arn = f"arn:{partition}:elasticache:{ctx.region}:{ctx.account}:replicationgroup:{live}"
    cfg = cw.get_resource_metrics_configuration(
        ResourceArn=live_arn)["ResourceMetricsConfiguration"]
    got = (cfg.get("ResourceArn"), cfg.get("MetricSelections"))
    assert got == (live_arn, _SELECTION), f"control configuration reads {got!r}"

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-rmcneg-bad-"),
                          _lone_template(absent))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack naming an absent group ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    got = handler_reason(failed_reason(stack_events(cf, bad_id), "Monitoring"),
                         ctx.account, absent)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    absent_arn = (f"arn:{partition}:elasticache:{ctx.region}:{ctx.account}:"
                  f"replicationgroup:{absent}")
    _expect_absent(cw, absent_arn, ctx.account, absent)

    delete_stack(cf, bad_id)
    delete_stack(cf, live_id)
    _expect_absent(cw, live_arn, ctx.account, live)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
