"""job-failure-message-longer-than-5000-characters-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "job-failure-message-longer-than-5000-characters-rejected"
GROUP = "validation"
SERVICES = ["codepipeline"]

_TAG = [{"Key": "sim2real", "Value": "codepipeline-job-failure-message-bound"}]
_MESSAGE_MAX = 5000
_DONE = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# The job worker: it reports one over-long failure, keeps what CodePipeline answered in the
# check's own bucket, then reports the failure again at exactly the documented maximum.
_WORKER = '''
import json

import boto3
from botocore.exceptions import ClientError

LIMIT = 5000


def handler(event, context):
    job = event["CodePipeline.job"]
    job_id = job["id"]
    conf = json.loads(job["data"]["actionConfiguration"]["configuration"]["UserParameters"])
    pipeline = boto3.client("codepipeline")
    text = (job_id + "/") * 200
    outcome = {"jobId": job_id}
    try:
        pipeline.put_job_failure_result(
            jobId=job_id, failureDetails={"type": "JobFailed", "message": text[:LIMIT + 1]})
        outcome["over"] = {"accepted": True}
    except ClientError as exc:
        outcome["over"] = {"code": exc.response["Error"]["Code"],
                           "message": exc.response["Error"]["Message"]}
    boto3.client("s3").put_object(Bucket=conf["bucket"], Key="outcome/" + job_id + ".json",
                                  Body=json.dumps(outcome).encode())
    pipeline.put_job_failure_result(
        jobId=job_id, failureDetails={"type": "JobFailed", "message": text[:LIMIT]})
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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _cap(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 30.0))


def _wait_for(ctx, read, ready, what: str, wanted_s: float = 300.0):
    """Re-read until ``ready`` holds; raises naming ``what`` and the last value on timeout."""
    stop = time.monotonic() + _cap(ctx, wanted_s)
    value = read()
    while not ready(value):
        if time.monotonic() > stop:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _assume_retry(ctx, call, code: str, marker: str):
    """Retry ``call`` while a freshly created role is refused as not yet assumable, bounded."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != code or marker not in err["Message"] or attempt == 9:
                raise
            if ctx.time_left() is not None and ctx.time_left() < 120:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _empty_versioned_bucket(s3, bucket: str) -> None:
    """Delete every version, then the bucket; a late artifact write earns a bounded retry."""
    for attempt in range(5):
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                errors = s3.delete_objects(Bucket=bucket,
                                           Delete={"Objects": doomed}).get("Errors")
                if errors:
                    raise RuntimeError(f"objects survived DeleteObjects in {bucket}: "
                                       f"{errors[:3]!r}")
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 4:
                raise
            time.sleep(2 ** attempt)


def _stop_if_running(cp, pipeline: str, execution_id: str) -> None:
    status = cp.get_pipeline_execution(
        pipelineName=pipeline, pipelineExecutionId=execution_id)["pipelineExecution"]["status"]
    if status not in _DONE:
        cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=execution_id,
                                   abandon=True, reason="check cleanup")


def _role(ctx, iam, service: str, statements: list) -> str:
    name = ctx.unique_name("sim2real-behav-cpjob-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return arn


def _invoke_state(cp, pipeline: str) -> dict:
    for stage in cp.get_pipeline_state(name=pipeline).get("stageStates", []):
        if stage["stageName"] == "Work":
            for action in stage.get("actionStates", []):
                if action["actionName"] == "Worker":
                    return action.get("latestExecution", {})
    return {}


def _outcomes(s3, bucket: str) -> list:
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="outcome/"):
        keys += [o["Key"] for o in page.get("Contents", [])]
    return keys


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda job worker's 5001-character failure message is refused with ValidationException and
    the job stays open; the 5000-character report then fails the action and is shown verbatim.
    """
    cp = ctx.client("codepipeline")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-behav-cpjob-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_versioned_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    source = io.BytesIO()
    with zipfile.ZipFile(source, "w") as zf:
        zf.writestr("build.txt", "job failure message bound\n")
    s3.put_object(Bucket=bucket, Key="input/build.zip", Body=source.getvalue())

    worker_role = _role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["codepipeline:PutJobFailureResult"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/outcome/*"},
    ])

    function = ctx.unique_name("sim2real-behav-cpjob-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as zf:
        zf.writestr("worker.py", _WORKER)
    function_arn = _assume_retry(ctx, lambda: lam.create_function(
        FunctionName=function, Runtime="python3.12", Handler="worker.handler",
        Role=worker_role, Code={"ZipFile": code.getvalue()}, Timeout=60, MemorySize=128,
        Tags={"sim2real": "codepipeline-job-failure-message-bound"}),
        "InvalidParameterValueException", "assume")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function),
                             "ResourceNotFoundException"))
    state = _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=function)["State"],
                      lambda s: s in ("Active", "Failed"), "the worker function to settle")
    assert state == "Active", f"the worker function settled in state {state!r}"

    pipeline_role = _role(ctx, iam, "codepipeline.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                    "s3:GetBucketVersioning", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["lambda:InvokeFunction"], "Resource": function_arn},
        {"Effect": "Allow", "Action": ["lambda:ListFunctions"], "Resource": "*"},
    ])

    pipeline = ctx.unique_name("sim2real-behav-cpjob-")
    declaration = {
        "name": pipeline, "roleArn": pipeline_role, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": "input/build.zip",
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Build"}]}]},
            {"name": "Work", "actions": [{
                "name": "Worker", "runOrder": 1,
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda",
                                 "version": "1"},
                "configuration": {"FunctionName": function,
                                  "UserParameters": json.dumps({"bucket": bucket})}}]},
        ],
    }
    _assume_retry(ctx, lambda: cp.create_pipeline(
        pipeline=declaration, tags=[{"key": "sim2real", "value": "job-failure"}]),
        "InvalidStructureException", "AssumeRole")
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=pipeline),
                             "PipelineNotFoundException"))

    # CreatePipeline starts the first execution itself.
    summaries = _wait_for(
        ctx, lambda: cp.list_pipeline_executions(pipelineName=pipeline)
        ["pipelineExecutionSummaries"], lambda s: len(s) >= 1, "the first execution")
    execution_id = summaries[-1]["pipelineExecutionId"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(cp, pipeline, execution_id),
                             "PipelineNotFoundException", "PipelineExecutionNotFoundException"))
    assert isinstance(execution_id, str) and _UUID.fullmatch(execution_id), (
        f"the execution id is not a UUID: length {len(str(execution_id))}")

    final = _wait_for(
        ctx, lambda: cp.get_pipeline_execution(pipelineName=pipeline,
                                               pipelineExecutionId=execution_id)
        ["pipelineExecution"]["status"], lambda s: s in _DONE, "the execution to finish")
    assert final == "Failed", f"the execution whose worker reported failure ended {final!r}"

    shown = _invoke_state(cp, pipeline)
    details = shown.get("errorDetails", {})
    assert shown.get("status") == "Failed" and details.get("code") == "JobFailed", (
        f"the worker action is shown as {shown.get('status')!r} with {details.get('code')!r}")
    message = details.get("message") or ""
    # The worker built its report from the job id, so the shown message names the failed job.
    job_id = message[:36]
    assert _UUID.fullmatch(job_id), (
        f"the action's error message does not start with a job id: {message[:80]!r}")
    assert message == ((job_id + "/") * 200)[:_MESSAGE_MAX], (
        f"the action's error message has length {len(message)}, first characters "
        f"{message[:80]!r}; expected the {_MESSAGE_MAX}-character report for its job")

    key = f"outcome/{job_id}.json"
    _wait_for(ctx, lambda: _outcomes(s3, bucket), lambda k: key in k,
              "the worker's outcome object for the failed job")
    outcome = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    assert outcome.get("jobId") == job_id, "the outcome object records another job id"
    assert outcome["over"] == {
        "code": "ValidationException",
        "message": "1 validation error detected: Value at 'failureDetails.message' failed to "
                   f"satisfy constraint: Member must have length less than or equal to "
                   f"{_MESSAGE_MAX}"}, (
        f"a {_MESSAGE_MAX + 1}-character failure message was answered {outcome['over']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
