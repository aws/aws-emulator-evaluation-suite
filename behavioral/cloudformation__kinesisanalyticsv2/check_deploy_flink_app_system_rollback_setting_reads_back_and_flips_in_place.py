"""deploy-flink-app-system-rollback-setting-reads-back-and-flips-in-place."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-flink-app-system-rollback-setting-reads-back-and-flips-in-place"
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

    Grade the error afterwards with refusal(); a success past the deadline fails.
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


def refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def assert_application_arn(ctx, arn, app):
    """Assert ``arn`` is the ARN of Flink application ``app`` in the check's Region."""
    shape = (rf"arn:aws[a-z-]*:kinesisanalytics:{re.escape(ctx.region)}:\d{{12}}:"
             rf"application/{re.escape(app)}")
    assert isinstance(arn, str) and re.fullmatch(shape, arn), (
        f"ApplicationARN {re.sub(r'[0-9]{12}', '<account>', str(arn))!r} is not "
        f"arn:<partition>:kinesisanalytics:{ctx.region}:<account>:application/{app}")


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


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's Flink app reports its RollbackEnabled setting through DescribeApplication.

    A stack update turning it off is applied in place: same ARN and creation time, one more
    version, and the flag now reads false; deleting the stack deletes the application.
    """
    cf = ctx.client("cloudformation")
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-rbflag-").lower()
    app = ctx.unique_name("sim2real-xsvc-rbflag-app-")
    stack = ctx.unique_name("sim2real-xsvc-rbflag-stack-")
    _code_bucket(ctx, s3, bucket)

    stack_id = create_stack(ctx, cf, stack, _template(app, bucket, True),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    ref = stack_outputs(cf, stack_id)["StreamRef"]
    assert ref == app, f"the application's Ref is {ref!r}, expected its name {app!r}"

    listed = until(
        lambda: [s for s in paginate(kda, "list_applications", "ApplicationSummaries")
                 if s["ApplicationName"] == app], bool)
    assert len(listed) == 1, f"ListApplications holds {len(listed)} entries named {app!r}"

    before = _detail(kda, app)
    assert_application_arn(ctx, before["ApplicationARN"], app)
    assert listed[0]["ApplicationARN"] == before["ApplicationARN"], (
        f"ListApplications ARN {listed[0]['ApplicationARN']!r} != Describe "
        f"{before['ApplicationARN']!r}")
    assert _rollback_flag(before) is True, (
        f"declared RollbackEnabled true, DescribeApplication reads {_rollback_flag(before)!r}")
    assert before["ApplicationStatus"] == "READY", (
        f"a deployed, never started application reads {before['ApplicationStatus']!r}")

    cf.update_stack(StackName=stack_id, TemplateBody=_template(app, bucket, False),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"the update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Stream')!r}")
    after = until(lambda: _detail(kda, app), lambda d: _rollback_flag(d) is not True)
    assert _rollback_flag(after) is False, (
        f"after the update RollbackEnabled reads {_rollback_flag(after)!r}, expected False")
    same = {k: (before[k], after[k]) for k in ("ApplicationARN", "CreateTimestamp")}
    assert all(b == a for b, a in same.values()), f"the update replaced the application: {same!r}"
    assert after["ApplicationVersionId"] == before["ApplicationVersionId"] + 1, (
        f"version went {before['ApplicationVersionId']} -> {after['ApplicationVersionId']}, "
        "expected exactly one more")
    assert after["ApplicationStatus"] == "READY", (
        f"the updated application reads {after['ApplicationStatus']!r}, expected 'READY'")

    delete_stack(cf, stack_id)
    until_raises(lambda: kda.describe_application(ApplicationName=app))
    code, message = refusal(lambda: kda.describe_application(ApplicationName=app))
    assert code == "ResourceNotFoundException", f"the deleted application answers {code!r}"
    assert message.startswith("Application '") and message.endswith("' does not exist."), (
        f"the deleted application's refusal reads {message!r}")
    assert app in message, f"the refusal {message!r} does not name the application"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
