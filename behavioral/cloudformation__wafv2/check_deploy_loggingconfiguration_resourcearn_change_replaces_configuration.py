"""deploy-loggingconfiguration-resourcearn-change-replaces-configuration."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-loggingconfiguration-resourcearn-change-replaces-configuration"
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



# ---- Check-specific: the template, then run(). ----

_NO_CONFIG = ("WAFNonexistentItemException",
              "AWS WAF couldn’t perform the operation because your resource doesn’t exist.")


def _acl(name):
    return {"Type": "AWS::WAFv2::WebACL", "Properties": {
        "Name": name, "Scope": "REGIONAL", "DefaultAction": {"Allow": {}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "logmove"},
    }}


def _two_acl_template(base, bucket_name, logged):
    """Web ACLs Left and Right, one S3 log bucket, and logging attached to ``logged``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Left": _acl(f"{base}-left"),
            "Right": _acl(f"{base}-right"),
            "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket_name,
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True, "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True, "RestrictPublicBuckets": True},
            }},
            "Logs": {"Type": "AWS::WAFv2::LoggingConfiguration", "Properties": {
                "ResourceArn": {"Fn::GetAtt": [logged, "Arn"]},
                "LogDestinationConfigs": [{"Fn::GetAtt": ["Bucket", "Arn"]}],
            }},
        },
        "Outputs": {
            "LeftArn": {"Value": {"Fn::GetAtt": ["Left", "Arn"]}},
            "RightArn": {"Value": {"Fn::GetAtt": ["Right", "Arn"]}},
            "BucketArn": {"Value": {"Fn::GetAtt": ["Bucket", "Arn"]}},
            "LogsRef": {"Value": {"Ref": "Logs"}},
        },
    })


def _clear_bucket(s3, bucket):
    """Remove every object WAF delivery placed in ``bucket`` so the stack can delete it."""
    try:
        for _ in range(10):
            listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
            if not listed:
                return
            for obj in listed:
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        raise AssertionError(f"{bucket} still holds objects after 10 passes")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _logged_arns(wafv2, needle):
    """ResourceArn of every REGIONAL logging configuration containing ``needle``, all pages."""
    found, kw = [], {"Scope": "REGIONAL", "Limit": 100}
    while True:
        page = wafv2.list_logging_configurations(**kw)
        found += [c["ResourceArn"] for c in page.get("LoggingConfigurations", [])
                  if needle in c["ResourceArn"]]
        if not page.get("NextMarker") or not page.get("LoggingConfigurations"):
            return sorted(found)
        kw["NextMarker"] = page["NextMarker"]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pointing a CloudFormation LoggingConfiguration at another web ACL replaces it.

    The new web ACL logs to the same bucket and the old web ACL has no logging configuration left.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wafv2-loggingconfiguration.html
    """
    cf = ctx.client("cloudformation")
    wafv2 = ctx.client("wafv2")
    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-xsvc-logmove-")
    bucket = ctx.unique_name("aws-waf-logs-sim2real-")

    stack_id = create_stack(ctx, cf, f"{base}-stack", _two_acl_template(base, bucket, "Left"))
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    left, right = out["LeftArn"], out["RightArn"]
    assert out["LogsRef"] == left, f"Ref(Logs) {out['LogsRef']!r} before the move"
    conf = wafv2.get_logging_configuration(ResourceArn=left)["LoggingConfiguration"]
    assert conf["LogDestinationConfigs"] == [out["BucketArn"]], (
        f"left web ACL logs to {conf['LogDestinationConfigs']!r}"
    )
    expect_error(lambda: wafv2.get_logging_configuration(ResourceArn=right), *_NO_CONFIG)

    # ResourceArn is create-only: the update replaces the configuration on the other web ACL.
    cf.update_stack(StackName=stack_id, TemplateBody=_two_acl_template(base, bucket, "Right"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"move ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    moved = stack_outputs(cf, stack_id)
    assert (moved["LogsRef"], moved["LeftArn"], moved["RightArn"]) == (right, left, right), (
        f"after the move Ref(Logs) {moved['LogsRef']!r}, web ACLs "
        f"{(moved['LeftArn'], moved['RightArn'])!r}"
    )
    conf = wafv2.get_logging_configuration(ResourceArn=right)["LoggingConfiguration"]
    got = (conf["ResourceArn"], conf["LogDestinationConfigs"])
    assert got == (right, [out["BucketArn"]]), f"right web ACL logging reads {got!r}"
    expect_error(lambda: wafv2.get_logging_configuration(ResourceArn=left), *_NO_CONFIG)
    listed = until(lambda: _logged_arns(wafv2, f"/webacl/{base}-"), lambda arns: arns == [right])
    assert listed == [right], f"ListLoggingConfigurations {listed!r}"

    _clear_bucket(s3, bucket)
    delete_stack(cf, stack_id)
    expect_error(lambda: wafv2.get_logging_configuration(ResourceArn=right), *_NO_CONFIG)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
