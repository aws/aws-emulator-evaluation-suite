"""unreported-lambda-job-holds-until-a-put-job-failure-result-settles-it."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unreported-lambda-job-holds-until-a-put-job-failure-result-settles-it"
GROUP = "job-results"
SERVICES = ["codepipeline"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
# The jobId pattern the service model declares: a lowercase UUID.
_JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# The function only records which job it was handed; it never reports a result, so the job
# stays open until something else settles it.
_HANDLER = '''
import json
import time

import boto3
from botocore.exceptions import ClientError

_s3 = boto3.client("s3")


def handler(event, context):
    job = event["CodePipeline.job"]
    data = job["data"]
    conf = data["actionConfiguration"]["configuration"]
    target = json.loads(conf["UserParameters"])["bucket"]
    note = {"id": job["id"], "dataKeys": sorted(data), "configuration": conf}
    for attempt in range(6):
        try:
            _s3.put_object(Bucket=target, Key="jobs/" + job["id"] + ".json",
                           Body=json.dumps(note).encode())
            return {"recorded": job["id"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 5:
                raise
            time.sleep(2 + 2 * attempt)
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 60.0))


def _poll(ctx, read, done, want_s: float, what: str):
    """Read until ``done(value)``; raises naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + _budget(ctx, want_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read: {value!r}")
        time.sleep(2)


def _with_iam_retry(fn, codes: tuple[str, ...]):
    """Call ``fn`` until a just-created role is usable: at most 10 attempts with backoff."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three consecutive reads find it absent; raise if it keeps coming back."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise AssertionError(f"{len(errors)} object version(s) were not deleted: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpho-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("payload.txt", "revision one\n")
    s3.put_object(Bucket=bucket, Key="src/payload.zip", Body=archive.getvalue())
    return bucket


def _make_role(ctx, iam, service: str, statements: list) -> str:
    name = ctx.unique_name("sim2real-cpho-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _make_function(ctx, bucket: str) -> tuple[str, str]:
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-cpho-fn-")
    role = _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/jobs/*"}])
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    arn = _with_iam_retry(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=role, Handler="index.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=60, MemorySize=128,
        Tags={"sim2real": CHECK}), ("InvalidParameterValueException",))["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn, arn


def _stop_open_executions(cp, name: str) -> None:
    for page in cp.get_paginator("list_pipeline_executions").paginate(pipelineName=name):
        for summary in page["pipelineExecutionSummaries"]:
            if summary["status"] in ("InProgress", "Stopping"):
                try:
                    cp.stop_pipeline_execution(pipelineName=name, abandon=True,
                                               pipelineExecutionId=summary["pipelineExecutionId"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in (
                            "PipelineExecutionNotStoppableException",
                            "DuplicatedStopRequestException"):
                        raise
    cp.delete_pipeline(name=name)


def _definition(name, role, bucket, fn) -> dict:
    s3_source = {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"}
    invoke = {"category": "Invoke", "owner": "AWS", "provider": "Lambda", "version": "1"}
    approval = {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"}
    return {
        "name": name, "roleArn": role, "pipelineType": "V2", "executionMode": "QUEUED",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Object", "actionTypeId": s3_source, "runOrder": 1,
                "outputArtifacts": [{"name": "Src"}],
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "src/payload.zip",
                                  "PollForSourceChanges": "false"}}]},
            {"name": "Work", "actions": [{
                "name": "Hold", "actionTypeId": invoke, "runOrder": 1,
                "configuration": {"FunctionName": fn,
                                  "UserParameters": json.dumps({"bucket": bucket})}}]},
            {"name": "Gate", "actions": [{
                "name": "Await", "actionTypeId": approval, "runOrder": 1}]},
        ],
    }


def _hold_actions(cp, name: str, execution: str) -> list:
    details = cp.list_action_executions(
        pipelineName=name, filter={"pipelineExecutionId": execution})["actionExecutionDetails"]
    return [d for d in details if d["actionName"] == "Hold"]


def _gate_actions(cp, name: str, execution: str) -> list:
    details = cp.list_action_executions(
        pipelineName=name, filter={"pipelineExecutionId": execution})["actionExecutionDetails"]
    return [d for d in details if d["stageName"] == "Gate"]


def _job_from(s3, bucket: str, key: str) -> str:
    """The job id a recorded key names, shaped as the model's jobId and the one the function saw."""
    job_id = key[len("jobs/"):-len(".json")]
    assert _JOB_ID.fullmatch(job_id), (
        f"the job id handed to the function is not a lowercase UUID ({len(job_id)} chars)")
    note = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    assert note["id"] == job_id, "the function recorded a job id other than the one its key names"
    return job_id


def _open_job(ctx, cp, s3, name: str, bucket: str) -> tuple[str, str]:
    """The pipeline's one execution and the job id its Lambda action handed the function."""
    execution = _poll(
        ctx, lambda: cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"],
        lambda rows: len(rows) == 1, 120, "the execution CreatePipeline starts")[0]["pipelineExecutionId"]
    for _ in range(3):
        # A Lambda action the pipeline role could not yet invoke fails; retry only that stage.
        seen = _poll(
            ctx, lambda: (s3.list_objects_v2(Bucket=bucket, Prefix="jobs/").get("Contents", []),
                          _hold_actions(cp, name, execution)),
            lambda v: v[0] or any(d["status"] == "Failed" for d in v[1]),
            240, "the Lambda action handing its job to the function")
        if seen[0]:
            return execution, _job_from(s3, bucket, seen[0][0]["Key"])
        cp.retry_stage_execution(pipelineName=name, stageName="Work",
                                 pipelineExecutionId=execution, retryMode="FAILED_ACTIONS")
    raise AssertionError(f"the Lambda action kept failing: {_hold_actions(cp, name, execution)!r}")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda action whose function returns without reporting stays InProgress and holds the
    stage for longer than a reported job takes to settle; PutJobFailureResult then fails the
    action with the reported details and ends the run.

    Reference: https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-Lambda.html
    """
    cp, s3, iam = ctx.client("codepipeline"), ctx.client("s3"), ctx.client("iam")
    bucket = _make_bucket(ctx)
    fn, fn_arn = _make_function(ctx, bucket)
    role = _make_role(ctx, iam, "codepipeline.amazonaws.com", [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                       "s3:GetBucketVersioning", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}])
    name = ctx.unique_name("sim2real-cpho-")
    _with_iam_retry(lambda: cp.create_pipeline(pipeline=_definition(name, role, bucket, fn),
                                               tags=[{"key": "sim2real", "value": CHECK}]),
                    ("InvalidStructureException",))
    ctx.on_cleanup(_teardown(lambda: _stop_open_executions(cp, name), "PipelineNotFoundException"))

    # Control on the same wiring: a job reported at once measures how fast a report settles it.
    first, first_job = _open_job(ctx, cp, s3, name, bucket)
    reported = time.monotonic()
    cp.put_job_failure_result(jobId=first_job, failureDetails={
        "type": "JobFailed", "message": "settled at once"})
    settled = _poll(ctx, lambda: _hold_actions(cp, name, first),
                    lambda d: d and d[0]["status"] != "InProgress", 120, "the control job failing")
    latency = time.monotonic() - reported
    assert [d["status"] for d in settled] == ["Failed"], (
        f"the control job's failure report should fail its action, got {settled!r}")
    _poll(ctx, lambda: cp.get_pipeline_execution(
        pipelineName=name, pipelineExecutionId=first)["pipelineExecution"]["status"],
        lambda s: s not in ("InProgress", "Stopping"), 120, "the control execution ending")

    execution = cp.start_pipeline_execution(name=name)["pipelineExecutionId"]
    key = _poll(
        ctx, lambda: [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix="jobs/")
                      .get("Contents", []) if o["Key"] != f"jobs/{first_job}.json"],
        bool, 240, "the second execution handing its job to the function")[0]
    job_id = _job_from(s3, bucket, key)
    # The function has returned; a target that settles the job on its return fails this hold,
    # which lasts at least three times the control's measured settle latency.
    deadline = time.monotonic() + _budget(ctx, max(3 * latency, 10.0))
    while True:
        hold = _hold_actions(cp, name, execution)
        assert [d["status"] for d in hold] == ["InProgress"], (
            f"an unreported Lambda job must keep its action InProgress, got {hold!r}")
        gate = _gate_actions(cp, name, execution)
        assert gate == [], f"the next stage ran before the job was reported: {gate!r}"
        if time.monotonic() > deadline:
            break
        time.sleep(2)

    message = f"declined by {fn}"
    cp.put_job_failure_result(jobId=job_id, failureDetails={
        "type": "JobFailed", "message": message, "externalExecutionId": "attempt-7"})
    hold = _poll(ctx, lambda: _hold_actions(cp, name, execution),
                 lambda d: d and d[0]["status"] != "InProgress", 120, "the job failing")
    assert [d["status"] for d in hold] == ["Failed"], (
        f"PutJobFailureResult should fail the Lambda action, got {hold!r}")
    result = hold[0]["output"]["executionResult"]
    # For a Lambda action the function's name stands as the external execution id.
    assert result.get("externalExecutionId") == fn, (
        f"the Lambda action's externalExecutionId should be its function name: {result!r}")
    assert result.get("errorDetails") == {"code": "JobFailed"}, (
        f"the reported failure type should be the action's error code: {result!r}")
    assert result.get("externalExecutionSummary") == message, (
        f"the reported failure message did not reach the action: {result!r}")
    ended = _poll(ctx, lambda: cp.get_pipeline_execution(
        pipelineName=name, pipelineExecutionId=execution)["pipelineExecution"],
        lambda e: e["status"] not in ("InProgress", "Stopping"), 120, "the execution ending")
    assert ended["status"] == "Failed", f"a failed job should fail the run, got {ended['status']!r}"
    gate = _gate_actions(cp, name, execution)
    assert gate == [], f"a stage after the failed job ran: {gate!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
