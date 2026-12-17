"""deploy-flink-delete-snapshot-with-a-mismatched-creation-timestamp-rejected."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-flink-delete-snapshot-with-a-mismatched-creation-timestamp-rejected"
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
    """CreateStack tagged with its own name, its delete registered before the call."""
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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn()`` raises; an unexpected success fails loudly."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# ---- Check-specific: a running PyFlink job deployed by a stack, one enhanced snapshot of it. ----

_FLINK = "FLINK-1_20"
_KEY = "code/pipeline.zip"
_PIPELINE = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

env = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
env.execute_sql("CREATE TABLE counter (n BIGINT) WITH ("
                "'connector' = 'datagen', 'rows-per-second' = '1', "
                "'fields.n.min' = '1', 'fields.n.max' = '1000')")
env.execute_sql("CREATE TABLE sink (doubled BIGINT) WITH ('connector' = 'blackhole')")
env.execute_sql("INSERT INTO sink SELECT n * 2 FROM counter")
"""


def _gone(undo, *codes):
    """A cleanup running ``undo()``; only the resource's own not-found ``codes`` mean done."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _pipeline_zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("pipeline/main.py", _PIPELINE)
    return out.getvalue()


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _app_template(app: str, role_arn: str, bucket_arn: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pipeline": {"Type": "AWS::KinesisAnalyticsV2::Application", "Properties": {
            "ApplicationName": app,
            "RuntimeEnvironment": _FLINK,
            "ServiceExecutionRole": role_arn,
            "ApplicationConfiguration": {
                "ApplicationCodeConfiguration": {
                    "CodeContentType": "ZIPFILE",
                    "CodeContent": {"S3ContentLocation": {"BucketARN": bucket_arn,
                                                          "FileKey": _KEY}},
                },
                "EnvironmentProperties": {"PropertyGroups": [{
                    "PropertyGroupId": "kinesis.analytics.flink.run.options",
                    "PropertyMap": {"python": "pipeline/main.py"},
                }]},
                "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
                    "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                    "AutoScalingEnabled": False}},
                "ApplicationSnapshotConfiguration": {
                    "SnapshotsEnabled": True, "SnapshotMode": "ENHANCED_SNAPSHOTS"},
            },
        }}},
        "Outputs": {"PipelineName": {"Value": {"Ref": "Pipeline"}}},
    })


def _status(kda, app: str) -> str:
    return kda.describe_application(ApplicationName=app)["ApplicationDetail"]["ApplicationStatus"]


def _settle(kda, app: str, want: str, budget_s: float) -> str:
    """Poll the application's status every 2 s until it reads ``want``; return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(kda, app)
        if status == want:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"application still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _halt(kda, app: str) -> None:
    """Force-stop a running application, skipping its stop-time snapshot, and wait until READY."""
    if _status(kda, app) == "RUNNING":
        kda.stop_application(ApplicationName=app, Force=True)
    _settle(kda, app, "READY", 420.0)


def _snapshot_status(kda, name: str) -> str:
    return kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"]["SnapshotStatus"]


def _take_snapshot(ctx, kda, app: str, prefix: str) -> str:
    """CreateSnapshot until one ends READY (at most four tries); return its name.

    A snapshot taken while the job is still being scheduled can end FAILED; its reason is kept.
    """
    reasons = []
    for _ in range(4):
        name = ctx.unique_name(prefix)
        op = kda.create_snapshot(ApplicationName=app, SnapshotName=name)["SnapshotOperationId"]
        ctx.on_cleanup(_gone(lambda n=name: _forget(kda, n), "ResourceNotFoundException"))
        deadline = time.monotonic() + 300.0
        status = _snapshot_status(kda, name)
        while status not in ("READY", "FAILED"):
            if time.monotonic() > deadline:
                raise AssertionError(f"snapshot still {status!r} after 300s")
            time.sleep(2)
            status = _snapshot_status(kda, name)
        if status == "READY":
            return name
        reasons.append(kda.describe_snapshot_operation(
            SnapshotName=name, SnapshotOperationId=op,
        )["SnapshotOperationInfoDetails"].get("SnapshotOperationFailureDetails"))
        time.sleep(2)
    raise AssertionError(f"no snapshot of the running application reached READY: {reasons!r}")


def _forget(kda, name: str) -> None:
    born = kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"][
        "SnapshotCreationTimestamp"]
    kda.delete_snapshot(SnapshotName=name, SnapshotCreationTimestamp=born)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteSnapshot naming a READY enhanced snapshot of a stack's running Flink app with the wrong
    creation time is refused and the snapshot stays READY; the creation time DescribeSnapshot
    reports deletes it, after which DescribeSnapshot reports it absent.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/snapshots-manage.html
    """
    cf = ctx.client("cloudformation")
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = ctx.unique_name("sim2real-xsvc-flinkts-")
    role = ctx.unique_name("sim2real-xsvc-flinkts-role-")
    app = ctx.unique_name("sim2real-xsvc-flinkts-app-")
    stack = ctx.unique_name("sim2real-xsvc-flinkts-stack-")

    s3.create_bucket(Bucket=bucket,
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_pipeline_zip())
    partition = s3.meta.partition
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": role}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "kinesisanalytics.amazonaws.com"}}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-pipeline-code",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                            "Resource": f"{bucket_arn}/{_KEY}"}]}))

    # The new role may not be assumable yet: a refused create rolls back, so retry a few times.
    for attempt in range(4):
        stack_id = create_stack(ctx, cf, f"{stack}-{attempt}",
                                _app_template(app, role_arn, bucket_arn))
        status = wait_stack(cf, stack_id, timeout_s=420.0)
        if status == "CREATE_COMPLETE":
            break
        delete_stack(cf, stack_id)
        time.sleep(2 ** (attempt + 1))  # IAM propagation has no observable condition to poll
    assert status == "CREATE_COMPLETE", (
        f"application stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    assert stack_outputs(cf, stack_id)["PipelineName"] == app, "the stack's Ref is not the app"
    snap_conf = kda.describe_application(ApplicationName=app)["ApplicationDetail"][
        "ApplicationConfigurationDescription"]["ApplicationSnapshotConfigurationDescription"]
    assert (snap_conf["SnapshotsEnabled"], snap_conf.get("SnapshotMode")) == (
        True, "ENHANCED_SNAPSHOTS"), f"the deployed app's snapshot configuration reads {snap_conf!r}"

    kda.start_application(ApplicationName=app, RunConfiguration={
        "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"}})
    ctx.on_cleanup(lambda: _halt(kda, app))
    _settle(kda, app, "RUNNING", 600.0)

    name = _take_snapshot(ctx, kda, app, "sim2real-xsvc-flinkts-snap-")
    info = kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"]
    born = info["SnapshotCreationTimestamp"]
    assert isinstance(born, datetime.datetime), f"SnapshotCreationTimestamp reads {born!r}"

    refused = _refusal(lambda: kda.delete_snapshot(
        SnapshotName=name, SnapshotCreationTimestamp=born + datetime.timedelta(seconds=1)))
    code, message = refused
    assert code == "InvalidArgumentException" and message.startswith(
        f"Snapshot '{name}'") and message.endswith(
        " has a different creation timestamp than the one provided. "
        "Please call DescribeSnapshot to fetch the current creation timestamp."), (
            f"DeleteSnapshot with a later creation time answered {refused!r}")
    after = kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"]
    assert (after["SnapshotStatus"], after["SnapshotCreationTimestamp"]) == ("READY", born), (
        f"after the refused delete the snapshot reads {after['SnapshotStatus']!r} "
        f"born {after['SnapshotCreationTimestamp']!r}, expected READY born {born!r}")

    accepted = kda.delete_snapshot(SnapshotName=name, SnapshotCreationTimestamp=born)
    assert accepted.get("SnapshotStatus") == "DELETING", (
        f"the matching delete answered SnapshotStatus {accepted.get('SnapshotStatus')!r}")
    deadline = time.monotonic() + 300.0
    while True:
        try:
            left = _snapshot_status(kda, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted snapshot still reads {left!r} after 300s")
        time.sleep(2)
    missing = _refusal(lambda: kda.describe_snapshot(SnapshotName=name))
    # The account the snapshot belonged to closes the message.
    code, message = missing
    assert code == "ResourceNotFoundException" and message.startswith(
        f"Snapshot '{name}' does not exist for account '") and message.endswith("'"), (
            f"DescribeSnapshot of the deleted snapshot answered {missing!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
