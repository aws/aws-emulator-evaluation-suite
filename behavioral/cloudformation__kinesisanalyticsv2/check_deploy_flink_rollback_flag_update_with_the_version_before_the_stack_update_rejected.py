"""deploy-flink-rollback-flag-update-with-the-version-before-the-stack-update-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-flink-rollback-flag-update-with-the-version-before-the-stack-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "kinesisanalyticsv2"]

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


# ---- Check-specific: the code bucket, the template, then run(). ----

_RUNTIME = "FLINK-1_20"
_CODE_KEY = "artifacts/stream-job.zip"


def _forgiving(undo, *gone_codes):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _empty_and_remove(s3, bucket: str) -> None:
    listing = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listing:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _code_bucket(ctx, s3, bucket: str) -> None:
    """A private bucket holding a zip with one PyFlink entry point the application points at."""
    # S3 takes no LocationConstraint for us-east-1, its default Region.
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_forgiving(lambda: _empty_and_remove(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app/entry.py", "print('stream job entry point')\n")
    s3.put_object(Bucket=bucket, Key=_CODE_KEY, Body=payload.getvalue())


def _template(app: str, bucket: str, rollback: bool) -> str:
    bucket_arn = {"Fn::Sub": f"arn:${{AWS::Partition}}:s3:::{bucket}"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
                }]},
                "Policies": [{"PolicyName": "fetch-code", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                        "Resource": {"Fn::Sub": f"arn:${{AWS::Partition}}:s3:::{bucket}/*"},
                    }]}}],
            }},
            "Stream": {"Type": "AWS::KinesisAnalyticsV2::Application", "Properties": {
                "ApplicationName": app,
                "RuntimeEnvironment": _RUNTIME,
                "ServiceExecutionRole": {"Fn::GetAtt": ["Runner", "Arn"]},
                "ApplicationConfiguration": {
                    "ApplicationCodeConfiguration": {
                        "CodeContentType": "ZIPFILE",
                        "CodeContent": {"S3ContentLocation": {
                            "BucketARN": bucket_arn, "FileKey": _CODE_KEY}},
                    },
                    "EnvironmentProperties": {"PropertyGroups": [{
                        "PropertyGroupId": "kinesis.analytics.flink.run.options",
                        "PropertyMap": {"python": "app/entry.py"},
                    }]},
                    "ApplicationSnapshotConfiguration": {"SnapshotsEnabled": False},
                    "ApplicationSystemRollbackConfiguration": {"RollbackEnabled": rollback},
                },
                "Tags": [{"Key": "sim2real-app", "Value": app}],
            }},
        },
        "Outputs": {"StreamRef": {"Value": {"Ref": "Stream"}}},
    })


def _detail(kda, app: str) -> dict:
    return kda.describe_application(ApplicationName=app)["ApplicationDetail"]


def _rollback_flag(detail: dict):
    config = detail.get("ApplicationConfigurationDescription", {})
    return config.get("ApplicationSystemRollbackConfigurationDescription", {}).get(
        "RollbackEnabled")


_STALE = "ConcurrentModificationException"


def _flag_update(kda, app: str, version: int, enabled: bool) -> dict:
    return kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=version,
        ApplicationConfigurationUpdate={"ApplicationSystemRollbackConfigurationUpdate": {
            "RollbackEnabledUpdate": enabled}})


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After a stack update moves a Flink app's version, an update naming the old version is refused.

    RollbackEnabled keeps the value the stack set and the version holds; the same update naming
    the current version is accepted and flips the flag.
    """
    cf = ctx.client("cloudformation")
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-rbstale-").lower()
    app = ctx.unique_name("sim2real-xsvc-rbstale-app-")
    stack = ctx.unique_name("sim2real-xsvc-rbstale-stack-")
    _code_bucket(ctx, s3, bucket)

    stack_id = create_stack(ctx, cf, stack, _template(app, bucket, False),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    first = _detail(kda, app)["ApplicationVersionId"]

    cf.update_stack(StackName=stack_id, TemplateBody=_template(app, bucket, True),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"the update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Stream')!r}")
    moved = until(lambda: _detail(kda, app), lambda d: _rollback_flag(d) is True)
    current = moved["ApplicationVersionId"]
    assert current == first + 1, f"the stack update moved the version {first} -> {current}"

    refused = (_STALE, "The provided application version ID does not match the most recent "
                       "version for the application.")
    expect_error(lambda: _flag_update(kda, app, first, False), *refused)
    held = _detail(kda, app)
    got = (_rollback_flag(held), held["ApplicationVersionId"])
    assert got == (True, current), f"after the refused update the app reads {got!r}"

    # Positive control: the identical update naming the current version is accepted.
    _flag_update(kda, app, current, False)
    flipped = until(lambda: _detail(kda, app), lambda d: _rollback_flag(d) is not True)
    got = (_rollback_flag(flipped), flipped["ApplicationVersionId"])
    assert got == (False, current + 1), f"after the accepted update the app reads {got!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: kda.describe_application(ApplicationName=app))
    missing = ("ResourceNotFoundException", f"Application '{app}' does not exist.")
    expect_error(lambda: kda.describe_application(ApplicationName=app), *missing)

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
