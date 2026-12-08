"""deploy-gameliftstreams-application-runtime-version-not-offered-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-gameliftstreams-application-runtime-version-not-offered-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "gameliftstreams"]

# CloudFormation helpers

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


# The template and the check
_REFUSED = (
    "'RuntimeEnvironment' does not specify a valid runtime environment configuration "
    "(Internal ID: <id>) (Service: GameLiftStreams, Status Code: 400, Request ID: <id>) "
    "(SDK Attempt Count: <n>)",
    "InvalidRequest",
)
_INTERNAL_ID = re.compile(r"\(Internal ID: [0-9a-f-]{36}\)")
_RUNTIME_TYPE = "UBUNTU"
_OFFERED_VERSION = "22_04_LTS"
_UNOFFERED_VERSION = "18_04_LTS"
_STACK_TIMEOUT_S = 900.0


def _content_bucket(ctx, s3):
    """A private bucket with a shebang launcher under one prefix; removed once both stacks are gone."""
    bucket = ctx.unique_name("sim2real-cfngls-rt-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def remove():
        try:
            keys = [{"Key": o["Key"]}
                    for o in paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"could not empty the content bucket: {errors!r}")
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(remove)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key="game/start.sh", Body=b"#!/bin/bash\ntrue\n")
    return bucket


def _template(bucket, description, version):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Game": {"Type": "AWS::GameLiftStreams::Application", "Properties": {
            "Description": description,
            "RuntimeEnvironment": {"Type": _RUNTIME_TYPE, "Version": version},
            "ExecutablePath": "start.sh",
            "ApplicationSourceUri": f"s3://{bucket}/game/",
        }}},
    })


def _apps_described(gls, description):
    return [a for a in paginate(gls, "list_applications", "Items")
            if a.get("Description") == description]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack-declared GameLift Streams application on an Ubuntu version not offered fails and rolls back.

    The handler refuses the runtime and no application exists, while the twin stack on the offered
    Ubuntu version deploys and reads back with that runtime.
    """
    cf = ctx.client("cloudformation")
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    bucket = _content_bucket(ctx, s3)
    good_desc = ctx.unique_name("sim2real cfn rt good ")
    bad_desc = ctx.unique_name("sim2real cfn rt bad ")

    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfngls-rt-good-"),
                           _template(bucket, good_desc, _OFFERED_VERSION))
    status = wait_stack(cf, good_id, timeout_s=_STACK_TIMEOUT_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good_arn = cf.describe_stack_resource(
        StackName=good_id, LogicalResourceId="Game"
    )["StackResourceDetail"]["PhysicalResourceId"]
    partition = good_id.split(":")[1]
    arn_shape = (rf"arn:{re.escape(partition)}:gameliftstreams:{re.escape(ctx.region)}:"
                 rf"{re.escape(ctx.account)}:application/[a-zA-Z0-9-]{{1,32}}")
    assert re.fullmatch(arn_shape, good_arn), (
        "the control stack's physical id is not a GameLift Streams application ARN "
        "in this account and Region"
    )
    runtime = gls.get_application(Identifier=good_arn)["RuntimeEnvironment"]
    assert runtime == {"Type": _RUNTIME_TYPE, "Version": _OFFERED_VERSION}, (
        f"control application runs on {runtime!r}"
    )

    bad_stack = ctx.unique_name("sim2real-cfngls-rt-bad-")
    bad_id = create_stack(ctx, cf, bad_stack, _template(bucket, bad_desc, _UNOFFERED_VERSION))
    status = wait_stack(cf, bad_id, timeout_s=_STACK_TIMEOUT_S)
    assert status == "ROLLBACK_COMPLETE", f"stack with the unoffered runtime ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation rather than the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Game")
    message, code = handler_reason(reason, ctx.account, bad_stack, bucket)
    got = (_INTERNAL_ID.sub("(Internal ID: <id>)", message), code)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    listed = until(lambda: _apps_described(gls, good_desc), bool)
    assert [a["Arn"] for a in listed] == [good_arn], (
        f"ListApplications shows {len(listed)} control application(s) under its description"
    )
    refused = _apps_described(gls, bad_desc)
    assert refused == [], f"{len(refused)} application(s) exist for the refused runtime"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
