"""deploy-loggingconfiguration-managedbyfirewallmanager-set-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-loggingconfiguration-managedbyfirewallmanager-set-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "wafv2"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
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



# ---- Check-specific: the template, then run(). ----

def _logged_acl_template(acl_name, bucket_name, managed=None):
    """A web ACL logging to its own S3 bucket; ``managed`` sets the read-only property."""
    logging_props = {"ResourceArn": {"Fn::GetAtt": ["Acl", "Arn"]},
                     "LogDestinationConfigs": [{"Fn::GetAtt": ["Sink", "Arn"]}]}
    if managed is not None:
        logging_props["ManagedByFirewallManager"] = managed
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Acl": {"Type": "AWS::WAFv2::WebACL", "Properties": {
                "Name": acl_name, "Scope": "REGIONAL", "DefaultAction": {"Block": {}},
                "VisibilityConfig": {"SampledRequestsEnabled": False,
                                     "CloudWatchMetricsEnabled": False, "MetricName": "fmowned"},
            }},
            "Sink": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket_name,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
            }},
            "Logging": {"Type": "AWS::WAFv2::LoggingConfiguration", "Properties": logging_props},
            # The attribute is a boolean, which no Output can carry: a boolean property of a
            # second web ACL takes it, beside a literal true.
            "Echo": {"Type": "AWS::WAFv2::WebACL", "Properties": {
                "Name": f"{acl_name}-echo", "Scope": "REGIONAL", "DefaultAction": {"Allow": {}},
                "VisibilityConfig": {
                    "SampledRequestsEnabled": True,
                    "CloudWatchMetricsEnabled": {
                        "Fn::GetAtt": ["Logging", "ManagedByFirewallManager"]},
                    "MetricName": "fmecho"},
            }},
        },
        "Outputs": {
            "AclArn": {"Value": {"Fn::GetAtt": ["Acl", "Arn"]}},
            "SinkArn": {"Value": {"Fn::GetAtt": ["Sink", "Arn"]}},
            "EchoArn": {"Value": {"Fn::GetAtt": ["Echo", "Arn"]}},
            "EchoId": {"Value": {"Fn::GetAtt": ["Echo", "Id"]}},
        },
    })


def _logged_acls(wafv2, marker_text):
    """Web ACL ARNs holding a REGIONAL customer logging configuration, filtered by ``marker_text``."""
    arns, kw = [], {"Scope": "REGIONAL", "Limit": 100}
    while True:
        page = wafv2.list_logging_configurations(**kw)
        arns += [c["ResourceArn"] for c in page.get("LoggingConfigurations", [])
                 if marker_text in c["ResourceArn"]]
        if not page.get("NextMarker") or not page.get("LoggingConfigurations"):
            return sorted(arns)
        kw["NextMarker"] = page["NextMarker"]


def _empty_bucket(s3, bucket):
    """Delete every object in ``bucket`` (logging delivery writes a prefix marker into it)."""
    try:
        for _ in range(5):
            keys = [{"Key": o["Key"]}
                    for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
            if not keys:
                return
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            assert not failed, f"could not empty {bucket}: {failed!r}"
        raise AssertionError(f"{bucket} was not empty after 5 rounds")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _deploy(ctx, cf, s3, stack, acl_name, managed=None):
    """Deploy the stack and wait; the bucket is emptied before the stack deletes."""
    bucket = ctx.unique_name("aws-waf-logs-sim2real-")
    stack_id = create_stack(ctx, cf, stack, _logged_acl_template(acl_name, bucket, managed))
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    return stack_id, wait_stack(cf, stack_id)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A LoggingConfiguration template that sets read-only ManagedByFirewallManager fails and rolls back.

    Without it the stack deploys, and GetAtt ManagedByFirewallManager yields WAFv2's boolean false.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wafv2-loggingconfiguration.html
    """
    cf = ctx.client("cloudformation")
    wafv2 = ctx.client("wafv2")
    s3 = ctx.client("s3")
    family = ctx.unique_name("sim2real-xsvc-fmlog-")
    good_acl, bad_acl = f"{family}-ok", f"{family}-set"

    # Control: the same template without the read-only property.
    good_id, status = _deploy(ctx, cf, s3, f"{family}-okstack", good_acl)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    out = stack_outputs(cf, good_id)
    conf = wafv2.get_logging_configuration(ResourceArn=out["AclArn"])["LoggingConfiguration"]
    got = (conf["ResourceArn"], conf["LogDestinationConfigs"], conf["ManagedByFirewallManager"],
           conf["LogType"], conf["LogScope"])
    assert got == (out["AclArn"], [out["SinkArn"]], False, "WAF_LOGS", "CUSTOMER"), (
        f"control logging configuration reads {got!r}"
    )
    echo = wafv2.get_web_acl(Name=f"{good_acl}-echo", Scope="REGIONAL", Id=out["EchoId"])
    vis = echo["WebACL"]["VisibilityConfig"]
    got = (echo["WebACL"]["ARN"], vis["SampledRequestsEnabled"], vis["CloudWatchMetricsEnabled"])
    assert got == (out["EchoArn"], True, conf["ManagedByFirewallManager"]), (
        f"web ACL fed GetAtt ManagedByFirewallManager reads {got!r}"
    )

    bad_id, status = _deploy(ctx, cf, s3, f"{family}-setstack", bad_acl, managed=True)
    assert status == "ROLLBACK_COMPLETE", f"stack setting the property ended {status!r}"
    events = stack_events(cf, bad_id)
    rows = decisive_rows(events, "Acl", "Sink", "Logging", "Echo")
    created = [("Acl", "CREATE_COMPLETE"), ("Sink", "CREATE_COMPLETE")]
    assert sorted(rows[:2]) == created and rows[2] == ("Logging", "CREATE_FAILED"), (
        f"decisive rows {rows!r}"
    )
    assert ("Echo", "CREATE_COMPLETE") not in rows, f"the dependent web ACL was created: {rows!r}"
    early = validation_rows(cf, bad_id)
    assert early == [], f"refused by early validation, not by the handler: {early!r}"
    failed = [e.get("ResourceStatusReason") for e in events
              if (e["LogicalResourceId"], e["ResourceStatus"]) == ("Logging", "CREATE_FAILED")]
    msg, code = handler_reason(failed[0], ctx.account, bad_acl)
    assert (msg, code) == ("ManagedByFirewallManager is a Read-Only property", "InvalidRequest"), (
        f"handler reason {(msg, code)!r}"
    )

    # Only the control's web ACL holds a logging configuration among this run's web ACLs.
    logged = _logged_acls(wafv2, f"/webacl/{family}-")
    assert logged == [out["AclArn"]], f"ListLoggingConfigurations {logged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
