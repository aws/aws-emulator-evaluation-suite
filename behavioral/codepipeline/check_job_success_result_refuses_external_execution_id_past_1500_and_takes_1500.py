"""job-success-result-refuses-external-execution-id-past-1500-and-takes-1500."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-success-result-refuses-external-execution-id-past-1500-and-takes-1500"
GROUP = "job-worker-results"
SERVICES = ["codepipeline"]

_LIMIT = 1500
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SOURCE_KEY = "input/source.zip"
_NOTE_PREFIX = "worker/"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}

# The worker writes down the job it was handed and leaves it open for the caller to report.
_WORKER = '''
import boto3

_store = boto3.client("s3")


def handler(event, context):
    job = event["CodePipeline.job"]
    bucket = job["data"]["actionConfiguration"]["configuration"]["UserParameters"]
    _store.put_object(Bucket=bucket, Key="worker/" + job["id"], Body=job["id"].encode())
    return {"noted": job["id"]}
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    cap = want_s if left is None else max(5.0, min(want_s, left - 60.0))
    return time.monotonic() + cap


def _wait_for(ctx, read, ready, want_s: float, what: str):
    """Read until ``ready(value)``; raise naming ``what`` and the last value at the deadline."""
    end = _deadline(ctx, want_s)
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _propagating(fn, code: str, attempts: int = 8):
    """Call ``fn``, retrying only ``code``, which a just-created role answers until IAM settles."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _role(ctx, iam, principal: str, statements: list) -> str:
    name = ctx.unique_name("sim2real-cpj-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: _drop_role(iam, r, "inline"), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _stop_running(cp, pipeline: str) -> None:
    """Abandon whatever execution is still running, then wait for every one to settle."""
    def running():
        pages = cp.get_paginator("list_pipeline_executions").paginate(pipelineName=pipeline)
        return [e for p in pages for e in p["pipelineExecutionSummaries"]
                if e["status"] not in _TERMINAL]

    for summary in running():
        if summary["status"] == "InProgress":
            cp.stop_pipeline_execution(pipelineName=pipeline,
                                       pipelineExecutionId=summary["pipelineExecutionId"],
                                       abandon=True, reason="cleanup")
    end = time.monotonic() + 40
    while running():
        if time.monotonic() > end:
            raise AssertionError("pipeline executions still running after 40 s of cleanup")
        time.sleep(2)


def _worker_action(cp, pipeline: str, execution: str) -> dict | None:
    pages = cp.get_paginator("list_action_executions").paginate(
        pipelineName=pipeline, filter={"pipelineExecutionId": execution})
    found = [a for p in pages for a in p["actionExecutionDetails"] if a["actionName"] == "Worker"]
    return found[0] if found else None


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A job's success report refuses an externalExecutionId of 1501 characters and leaves the job
    open; the same job then takes a 1500-character id and the run succeeds, the Lambda action's
    history naming the function, and a second report on the closed job is refused.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    cp = ctx.client("codepipeline")

    bucket = ctx.unique_name("sim2real-cpj-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("payload.txt", f"input for {bucket}\n")
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=archive.getvalue())

    bucket_arn = f"arn:aws:s3:::{bucket}"
    worker_role = _role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"{bucket_arn}/{_NOTE_PREFIX}*"}])

    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as zf:
        zf.writestr("worker.py", _WORKER)
    fn = ctx.unique_name("sim2real-cpj-fn-")
    fn_arn = _propagating(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=worker_role, Handler="worker.handler",
        Code={"ZipFile": code.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    fn_shape = rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn)}"
    assert re.fullmatch(fn_shape, fn_arn), f"CreateFunction returned FunctionArn {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pipeline_role = _role(ctx, iam, "codepipeline.amazonaws.com", [
        {"Effect": "Allow", "Resource": [bucket_arn, f"{bucket_arn}/*"],
         "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning",
                    "s3:GetBucketLocation", "s3:ListBucket", "s3:PutObject"]},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        {"Effect": "Allow", "Action": "lambda:ListFunctions", "Resource": "*"}])

    pipeline = ctx.unique_name("sim2real-cpj-pl-")
    definition = {
        "name": pipeline, "roleArn": pipeline_role, "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Fetch", "runOrder": 1,
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "Src"}]}]},
            {"name": "Work", "actions": [{
                "name": "Worker", "runOrder": 1,
                "actionTypeId": {"category": "Invoke", "owner": "AWS", "provider": "Lambda",
                                 "version": "1"},
                "configuration": {"FunctionName": fn, "UserParameters": bucket},
                "inputArtifacts": [{"name": "Src"}]}]},
        ],
    }
    _propagating(lambda: cp.create_pipeline(
        pipeline=definition, tags=[{"key": "sim2real", "value": CHECK}]),
        "InvalidStructureException")
    ctx.on_cleanup(_teardown(lambda p=pipeline: cp.delete_pipeline(name=p),
                             "PipelineNotFoundException"))
    ctx.on_cleanup(_teardown(lambda p=pipeline: _stop_running(cp, p), "PipelineNotFoundException"))

    # Creating a pipeline starts its first execution.
    runs = _wait_for(ctx, lambda: cp.list_pipeline_executions(pipelineName=pipeline)
                     ["pipelineExecutionSummaries"], bool, 120, "the first pipeline execution")
    execution = runs[0]["pipelineExecutionId"]
    assert _UUID.fullmatch(execution), f"the first execution id is not a UUID: {execution!r}"

    notes = _wait_for(ctx, lambda: s3.list_objects_v2(Bucket=bucket, Prefix=_NOTE_PREFIX)
                      .get("Contents", []), bool, 240, "the worker to receive its job")
    job_id = notes[0]["Key"][len(_NOTE_PREFIX):]
    assert _UUID.fullmatch(job_id), f"the job id handed to the worker is not a UUID: {job_id!r}"
    held = s3.get_object(Bucket=bucket, Key=notes[0]["Key"])["Body"].read().decode()
    assert held == job_id, f"the worker noted {held!r} under the key for {job_id!r}"

    seed = bucket + "-"
    accepted_id = (seed * (_LIMIT // len(seed) + 1))[:_LIMIT]
    too_long = accepted_id + "x"
    assert (len(accepted_id), len(too_long)) == (_LIMIT, _LIMIT + 1), "id lengths miscomputed"

    got = _refusal(lambda: cp.put_job_success_result(
        jobId=job_id, executionDetails={"externalExecutionId": too_long, "summary": "too long"}))
    assert got == ("ValidationException",
                   "1 validation error detected: Value at 'executionDetails.externalExecutionId'"
                   f" failed to satisfy constraint: Member must have length less than or equal"
                   f" to {_LIMIT}"), f"a {_LIMIT + 1}-character externalExecutionId gave {got!r}"

    # The refused report must not have closed the job: the action is still running.
    open_action = _worker_action(cp, pipeline, execution)
    assert open_action is not None and open_action["status"] == "InProgress", (
        f"after the refused report the Worker action should be InProgress, got {open_action!r}")
    state = cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=execution)
    assert state["pipelineExecution"]["status"] == "InProgress", (
        f"after the refused report the run should be InProgress, got "
        f"{state['pipelineExecution']['status']!r}")

    summary = f"worker finished for {pipeline}"
    cp.put_job_success_result(
        jobId=job_id, executionDetails={"externalExecutionId": accepted_id, "summary": summary})

    final = _wait_for(
        ctx, lambda: cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=execution)
        ["pipelineExecution"]["status"], lambda s: s in _TERMINAL, 180, "the run to finish")
    assert final == "Succeeded", f"the run ended {final!r} after a {_LIMIT}-character report"

    done = _wait_for(ctx, lambda: _worker_action(cp, pipeline, execution),
                     lambda a: a is not None and a["status"] == "Succeeded", 60,
                     "the Worker action execution to read Succeeded")
    # A Lambda invoke action's history names the function as its external execution, whatever
    # id the worker reported.
    kept = done.get("output", {}).get("executionResult", {}).get("externalExecutionId")
    assert kept == fn, (
        f"the Worker history should name the invoked function as its external execution; got "
        f"{len(kept) if isinstance(kept, str) else kept!r} characters")

    # A job takes one result: a second success report on the closed job is refused.
    again = _refusal(lambda: cp.put_job_success_result(jobId=job_id))
    assert again == (
        "InvalidJobStateException",
        f"The status of job with id {job_id} is already set to the desired value. It cannot be"
        " updated with the same status, but different result or output variables."), (
        f"a second report on the finished job gave {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
