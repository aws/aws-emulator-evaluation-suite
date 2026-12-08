"""deploy-gameliftstreams-application-round-trip-update-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-gameliftstreams-application-round-trip-update-and-delete"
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


_INTERNAL_ID = re.compile(r"\(Internal ID: [0-9a-f-]{36}\)")
_LAUNCHER = b"#!/bin/sh\necho streaming content placeholder\nexit 0\n"
_STACK_TIMEOUT_S = 900.0


def _source_bucket(ctx, s3):
    """A private bucket holding a one-file Linux launcher; emptied and deleted after the stack."""
    bucket = ctx.unique_name("sim2real-cfngls-src-")
    config = {}
    if ctx.region != "us-east-1":
        config["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **config)

    def empty_and_delete():
        try:
            listed = paginate(s3, "list_objects_v2", "Contents", Bucket=bucket)
            if listed:
                resp = s3.delete_objects(
                    Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]}
                )
                if resp.get("Errors"):
                    raise AssertionError(f"objects left in source bucket: {resp['Errors']!r}")
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(empty_and_delete)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key="content/launch.sh", Body=_LAUNCHER)
    return bucket


def _template(bucket, description, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"App": {"Type": "AWS::GameLiftStreams::Application", "Properties": {
            "Description": description,
            "RuntimeEnvironment": {"Type": "UBUNTU", "Version": "22_04_LTS"},
            "ExecutablePath": "launch.sh",
            "ApplicationSourceUri": f"s3://{bucket}/content/",
            "Tags": {"sim2real-app-label": label},
        }}},
        "Outputs": {
            "AppRef": {"Value": {"Ref": "App"}},
            "AppArn": {"Value": {"Fn::GetAtt": ["App", "Arn"]}},
            "AppId": {"Value": {"Fn::GetAtt": ["App", "Id"]}},
        },
    })


def _expect_absent(gls, arn):
    """GetApplication on ``arn`` fails ResourceNotFoundException naming it; the per-call id masked."""
    try:
        found = gls.get_application(Identifier=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), _INTERNAL_ID.sub("(Internal ID: <id>)", err.get("Message", "")))
        want = ("ResourceNotFoundException", f"Resource '{arn}' does not exist (Internal ID: <id>)")
        assert got == want, f"reading the deleted application failed {got!r}, expected {want!r}"
        return
    raise AssertionError(f"the deleted application still reads with status {found.get('Status')!r}")


def _listed_arns(gls):
    return [item["Arn"] for item in paginate(gls, "list_applications", "Items")]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack-declared GameLift Streams application reads back through GameLift Streams.

    Ref, Arn and Id, the content location, runtime, executable and tags match GetApplication; a
    Description update keeps the same application; deleting the stack makes it unreadable.
    """
    cf = ctx.client("cloudformation")
    gls = ctx.client("gameliftstreams")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-cfngls-app-")
    label = ctx.unique_name("label-")
    first = ctx.unique_name("sim2real cfn app first ")
    second = ctx.unique_name("sim2real cfn app second ")
    bucket = _source_bucket(ctx, s3)

    stack_id = create_stack(ctx, cf, stack, _template(bucket, first, label))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_TIMEOUT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,32}", out["AppId"]), (
        f"GetAtt Id is not a GameLift Streams application id: {len(out['AppId'])} chars"
    )
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="App"
    )["StackResourceDetail"]["PhysicalResourceId"]
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:gameliftstreams:{ctx.region}:{ctx.account}:application/{out['AppId']}"
    assert (physical, out["AppRef"], out["AppArn"]) == (arn, arn, arn), (
        f"physical id {physical!r}, Ref {out['AppRef']!r}, GetAtt Arn {out['AppArn']!r}; "
        f"expected each to be the application ARN built from GetAtt Id, {arn!r}"
    )

    listed = until(lambda: _listed_arns(gls), lambda arns: arn in arns)
    assert listed.count(arn) == 1, f"ListApplications lists the stack's application {listed.count(arn)} times"

    app = until(lambda: gls.get_application(Identifier=physical),
                lambda a: a["Status"] in ("READY", "ERROR"), timeout_s=600.0)
    got = {k: app.get(k) for k in ("Arn", "Id", "Description", "RuntimeEnvironment",
                                   "ExecutablePath", "ApplicationSourceUri", "Status")}
    want = {"Arn": arn, "Id": out["AppId"], "Description": first,
            "RuntimeEnvironment": {"Type": "UBUNTU", "Version": "22_04_LTS"},
            "ExecutablePath": "launch.sh", "ApplicationSourceUri": f"s3://{bucket}/content/",
            "Status": "READY"}
    assert got == want, f"GetApplication returned {got!r}, expected {want!r}"

    tag_map = gls.list_tags_for_resource(ResourceArn=arn)["Tags"]
    own = {k: v for k, v in tag_map.items() if not k.startswith("aws:")}
    assert own == {"sim2real": stack, "sim2real-app-label": label}, (
        f"user tags on the application {own!r}, expected the stack tag and the template tag"
    )
    system = {k: v for k, v in tag_map.items() if k.startswith("aws:")}
    want_system = {"aws:cloudformation:stack-name": stack, "aws:cloudformation:stack-id": stack_id,
                   "aws:cloudformation:logical-id": "App"}
    assert system == want_system, f"system tags {sorted(system)!r} do not name this stack and App"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(bucket, second, label))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_TIMEOUT_S)
    assert status == "UPDATE_COMPLETE", (
        f"description update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = until(lambda: gls.get_application(Identifier=arn),
                  lambda a: a.get("Description") == second)
    kept = {k: after.get(k) for k in ("Id", "CreatedAt", "Status")}
    assert kept == {"Id": app["Id"], "CreatedAt": app["CreatedAt"], "Status": "READY"}, (
        f"after an in-place Description update the application reads {kept!r}; "
        f"expected the same Id and CreatedAt, still READY"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: gls.get_application(Identifier=arn), timeout_s=300.0)
    _expect_absent(gls, arn)
    gone = until(lambda: _listed_arns(gls), lambda arns: arn not in arns)
    assert arn not in gone, "ListApplications still lists the deleted application"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
