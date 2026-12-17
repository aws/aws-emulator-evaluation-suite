"""deploy-flink-enhanced-snapshot-reads-back-and-is-gone-after-stack-delete."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-flink-enhanced-snapshot-reads-back-and-is-gone-after-stack-delete"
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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# ---- Check-specific: the Flink application the snapshot captures, the template, then run(). ----

_RUNTIME = "FLINK-1_20"
# What a capture reports while the job's tasks are still being deployed.
_NOT_YET_CAPTURABLE = (
    "ApplicationStateCaptureFailed",
    "The application state could not be captured. If logging is enabled, check the "
    "application's CloudWatch logs for details, then retry.",
)
_MISSING = "Snapshot '<name>' does not exist for account '<account>'"

# A self-contained streaming job: bundled generator rows, filtered, into a sink that drops them.
_PYFLINK_MAIN = """\
from pyflink.table import EnvironmentSettings, TableEnvironment

t_env = TableEnvironment.create(EnvironmentSettings.in_streaming_mode())
t_env.execute_sql(
    "CREATE TABLE readings (sensor INT, reading DOUBLE) WITH ("
    "'connector' = 'datagen', 'rows-per-second' = '2', "
    "'fields.sensor.min' = '1', 'fields.sensor.max' = '4')"
)
t_env.execute_sql("CREATE TABLE discard (sensor INT, reading DOUBLE) WITH ('connector' = 'blackhole')")
t_env.execute_sql("INSERT INTO discard SELECT sensor, reading FROM readings WHERE sensor > 1")
"""


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _job_archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("job/main.py", _PYFLINK_MAIN)
    return buf.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _make_app(kda, **kwargs) -> dict:
    """CreateApplication, retried with backoff while the fresh execution role is not yet usable."""
    for attempt in range(8):
        try:
            return kda.create_application(**kwargs)["ApplicationDetail"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("CreateApplication never accepted the execution role")


def _run_app(kda, app: str, budget_s: float) -> None:
    """StartApplication, then wait for its operation to succeed and the app to read RUNNING."""
    op_id = kda.start_application(ApplicationName=app, RunConfiguration={
        "ApplicationRestoreConfiguration": {"ApplicationRestoreType": "SKIP_RESTORE_FROM_SNAPSHOT"},
    })["OperationId"]
    deadline = time.monotonic() + budget_s
    op = until(
        lambda: kda.describe_application_operation(ApplicationName=app, OperationId=op_id)[
            "ApplicationOperationInfoDetails"],
        lambda o: o["OperationStatus"] != "IN_PROGRESS", budget_s)
    assert op["OperationStatus"] == "SUCCESSFUL", (
        f"StartApplication ended {op['OperationStatus']!r}: {op.get('OperationFailureDetails')!r}")
    status = until(
        lambda: kda.describe_application(ApplicationName=app)["ApplicationDetail"][
            "ApplicationStatus"],
        lambda s: s != "STARTING", max(30.0, deadline - time.monotonic()))
    assert status == "RUNNING", f"the started application reads {status!r}, not 'RUNNING'"


def _retire_app(kda, app: str, budget_s: float = 420.0) -> None:
    """Force-stop the application if it runs (no system snapshot), delete it, wait until gone."""
    deadline = time.monotonic() + budget_s
    while True:
        detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
        if detail["ApplicationStatus"] == "READY":
            kda.delete_application(ApplicationName=app, CreateTimestamp=detail["CreateTimestamp"])
            break
        if detail["ApplicationStatus"] == "RUNNING":
            kda.stop_application(ApplicationName=app, Force=True)
        if time.monotonic() > deadline:
            raise AssertionError(f"application still {detail['ApplicationStatus']!r} at delete")
        time.sleep(2)
    until_raises(lambda: kda.describe_application(ApplicationName=app),
                 max(30.0, deadline - time.monotonic()))


def _drop_snapshot(kda, name: str) -> None:
    born = kda.describe_snapshot(SnapshotName=name)["SnapshotInfoDetails"][
        "SnapshotCreationTimestamp"]
    kda.delete_snapshot(SnapshotName=name, SnapshotCreationTimestamp=born)


def _capturable(ctx, kda, app: str, base: str, budget_s: float = 420.0) -> str:
    """Take SDK snapshots until one is READY, proving the job's state can be captured.

    A capture taken before every task is deployed fails as ApplicationStateCaptureFailed, a
    failure the service documents as retryable.
    """
    deadline = time.monotonic() + budget_s
    for attempt in range(5):
        name = f"{base}-probe{attempt}"
        made = kda.create_snapshot(ApplicationName=app, SnapshotName=name,
                                   Tags=[{"Key": "sim2real", "Value": base}])
        ctx.on_cleanup(_gone_ok(lambda n=name: _drop_snapshot(kda, n),
                                "ResourceNotFoundException"))
        status = until(
            lambda n=name: kda.describe_snapshot(SnapshotName=n)["SnapshotInfoDetails"][
                "SnapshotStatus"],
            lambda s: s != "CREATING", max(30.0, deadline - time.monotonic()))
        if status == "READY":
            return name
        failure = kda.describe_snapshot_operation(
            SnapshotName=name, SnapshotOperationId=made["SnapshotOperationId"],
        )["SnapshotOperationInfoDetails"].get("SnapshotOperationFailureDetails", {})
        info = failure.get("ErrorInfo", {})
        got = (info.get("ErrorCode"), info.get("ErrorString"))
        assert got == _NOT_YET_CAPTURABLE, (
            f"the probe snapshot ended {status!r} with failure {failure!r}")
        if time.monotonic() > deadline:
            break
        time.sleep(min(4 * (attempt + 1), 16))
    raise AssertionError("no probe snapshot of the running application became READY")


def _template(app: str, snapshot: str, description: str) -> str:
    source = "SnapshotSourceDescription.SourceApplicationDescription."
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Capture": {"Type": "AWS::KinesisAnalyticsV2::Snapshot", "Properties": {
            "ApplicationName": app,
            "SnapshotName": snapshot,
            "SnapshotDescription": description,
            "Tags": [{"Key": "sim2real-capture", "Value": snapshot}],
        }}},
        "Outputs": {
            "CaptureRef": {"Value": {"Ref": "Capture"}},
            "CaptureArn": {"Value": {"Fn::GetAtt": ["Capture", "SnapshotArn"]}},
            "CaptureStatus": {"Value": {"Fn::GetAtt": ["Capture", "SnapshotStatus"]}},
            "CaptureRuntime": {"Value": {"Fn::GetAtt": ["Capture", "RuntimeEnvironment"]}},
            "CaptureInitiator": {"Value": {"Fn::GetAtt": ["Capture", "SnapshotInitiator"]}},
            "CaptureOperation": {"Value": {"Fn::GetAtt": ["Capture",
                                                          "SnapshotInitiatorOperation"]}},
            "SourceApp": {"Value": {"Fn::GetAtt": ["Capture", source + "ApplicationName"]}},
        },
    })


def _refusal(call, account: str, name: str) -> tuple:
    """``(code, masked message)`` of the ClientError ``call()`` raises; a success fails."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), masked(err.get("Message", ""), account, name)
    raise AssertionError(f"the call on the deleted snapshot succeeded: {result!r}")


def _own_snapshots(kda, app: str) -> dict:
    """``{SnapshotName: SnapshotArn}`` of every enhanced snapshot listed for ``app``."""
    return {s["SnapshotName"]: s["SnapshotArn"]
            for s in paginate(kda, "list_snapshots", "SnapshotInfoList",
                              SourceApplicationName=app)}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's KinesisAnalyticsV2 Snapshot of a running Flink app reads back through the service.

    Ref, GetAtts, properties, tags and source app match DescribeSnapshot and ListSnapshots; once
    the stack is deleted, Describe/DeleteSnapshot report it absent and the app's other one stays.
    """
    cf = ctx.client("cloudformation")
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cfnsnap-code-").lower()
    role = ctx.unique_name("sim2real-cfnsnap-run-")
    app = ctx.unique_name("sim2real-cfnsnap-app-")
    base = ctx.unique_name("sim2real-cfnsnap-")
    stack = ctx.unique_name("sim2real-cfnsnap-stack-")
    snapshot = ctx.unique_name("sim2real-cfnsnap-cap-")
    description = "state captured by the stack"

    # us-east-1 is S3's default bucket region and takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone_ok(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": base}]})
    s3.put_object(Bucket=bucket, Key="flink/job.zip", Body=_job_archive())

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}),
        Tags=[{"Key": "sim2real", "Value": base}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    iam.put_role_policy(RoleName=role, PolicyName="read-job", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                       "Resource": f"{bucket_arn}/flink/job.zip"}]}))

    detail = _make_app(
        kda,
        ApplicationName=app,
        RuntimeEnvironment=_RUNTIME,
        ServiceExecutionRole=role_arn,
        ApplicationConfiguration={
            "ApplicationCodeConfiguration": {
                "CodeContentType": "ZIPFILE",
                "CodeContent": {"S3ContentLocation": {"BucketARN": bucket_arn,
                                                      "FileKey": "flink/job.zip"}},
            },
            "EnvironmentProperties": {"PropertyGroups": [{
                "PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": "job/main.py"},
            }]},
            "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
                "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                "AutoScalingEnabled": False}},
            "ApplicationSnapshotConfiguration": {
                "SnapshotsEnabled": True, "SnapshotMode": "ENHANCED_SNAPSHOTS"},
        },
        Tags=[{"Key": "sim2real", "Value": base}],
    )
    ctx.on_cleanup(_gone_ok(lambda: _retire_app(kda, app), "ResourceNotFoundException"))

    _run_app(kda, app, 720.0)
    probe = _capturable(ctx, kda, app, base)
    version = kda.describe_application(ApplicationName=app)["ApplicationDetail"][
        "ApplicationVersionId"]

    stack_id = create_stack(ctx, cf, stack, _template(app, snapshot, description))
    ctx.on_cleanup(_gone_ok(lambda: _drop_snapshot(kda, snapshot), "ResourceNotFoundException"))
    status = wait_stack(cf, stack_id, timeout_s=480.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    out = stack_outputs(cf, stack_id)
    arn = f"arn:{stack_id.split(':')[1]}:kinesisanalytics:{ctx.region}:{ctx.account}:snapshot/{snapshot}"

    # Ref against ListSnapshots for the source app: the stack's capture beside the probe.
    listed = until(lambda: _own_snapshots(kda, app), lambda m: snapshot in m)
    assert listed.get(snapshot) == out["CaptureRef"] == arn, (
        f"ListSnapshots ARN {listed.get(snapshot)!r}, Ref {out['CaptureRef']!r}, want {arn!r}")
    assert probe in listed, f"the probe snapshot is missing from ListSnapshots: {sorted(listed)!r}"

    info = kda.describe_snapshot(SnapshotName=snapshot)["SnapshotInfoDetails"]
    source = info.get("SnapshotSourceDescription", {}).get("SourceApplicationDescription", {})
    got = {
        "SnapshotArn": info["SnapshotArn"],
        "SnapshotDescription": info.get("SnapshotDescription"),
        "SnapshotStatus": info["SnapshotStatus"],
        "RuntimeEnvironment": info.get("RuntimeEnvironment"),
        "SnapshotInitiator": info.get("SnapshotInitiator"),
        "SnapshotInitiatorOperation": info.get("SnapshotInitiatorOperation"),
        "ApplicationName": source.get("ApplicationName"),
        "ApplicationVersionId": source.get("ApplicationVersionId"),
        "ApplicationCreationTimestamp": source.get("ApplicationCreationTimestamp"),
    }
    want = {
        "SnapshotArn": arn, "SnapshotDescription": description, "SnapshotStatus": "READY",
        "RuntimeEnvironment": _RUNTIME, "SnapshotInitiator": "USER",
        "SnapshotInitiatorOperation": "CreateSnapshot", "ApplicationName": app,
        "ApplicationVersionId": version, "ApplicationCreationTimestamp": detail["CreateTimestamp"],
    }
    assert got == want, f"DescribeSnapshot reads {got!r}, expected {want!r}"

    # Each GetAtt equals the service's own value.
    atts = {k: out[k] for k in ("CaptureArn", "CaptureStatus", "CaptureRuntime",
                                "CaptureInitiator", "CaptureOperation", "SourceApp")}
    want_atts = {"CaptureArn": arn, "CaptureStatus": "READY", "CaptureRuntime": _RUNTIME,
                 "CaptureInitiator": "USER", "CaptureOperation": "CreateSnapshot",
                 "SourceApp": app}
    assert atts == want_atts, f"stack GetAtt outputs {atts!r}, expected {want_atts!r}"

    snap_tags = {t["Key"]: t["Value"] for t in
                 kda.list_tags_for_resource(ResourceARN=arn)["Tags"]}
    assert snap_tags == {"sim2real": stack, "sim2real-capture": snapshot}, (
        f"snapshot tags {snap_tags!r}")

    ops = [(o["SnapshotOperation"], o["SnapshotOperationStatus"]) for o in paginate(
        kda, "list_snapshot_operations", "SnapshotOperationInfoList", SnapshotName=snapshot)]
    assert ops == [("CreateSnapshot", "SUCCESSFUL")], f"the capture's operations read {ops!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: kda.describe_snapshot(SnapshotName=snapshot))
    gone = _refusal(lambda: kda.describe_snapshot(SnapshotName=snapshot), ctx.account, snapshot)
    assert gone == ("ResourceNotFoundException", _MISSING), (
        f"DescribeSnapshot after the stack delete raised {gone!r}")
    # The dead name is unusable too: deleting it by its creation timestamp is refused as missing.
    dead = _refusal(lambda: kda.delete_snapshot(
        SnapshotName=snapshot, SnapshotCreationTimestamp=info["SnapshotCreationTimestamp"]),
        ctx.account, snapshot)
    assert dead == ("ResourceNotFoundException", _MISSING), (
        f"DeleteSnapshot after the stack delete raised {dead!r}")
    remaining = until(lambda: _own_snapshots(kda, app), lambda m: snapshot not in m)
    assert probe in remaining, (
        f"the probe snapshot vanished with the stack's capture: {sorted(remaining)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
